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
//! [`mask_secrets`] replaces with `[REDACTED]`, in the text as it is written and, where it has escapes
//! ([`Decoded`]), in what they stand for (nothing else is decoded):
//!
//! 1. what follows a private key's PEM header;
//! 2. API keys and tokens with a known prefix, JSON web tokens, and the user
//!    and password of a URL or of a connection string; also the values of a
//!    URL's query and fragment, unless they are a version, a number of a page
//!    or the like, or name an algorithm;
//! 3. the value given to a name that says it is secret (`password = "x"`,
//!    `"d": "..."` in a JWK, `--password x`), also on a later line, whatever
//!    it looks like; and the value that a setting or an option with such a name
//!    has when it is not set (`getenv("DB_PASSWORD", "x")`,
//!    `process.env.API_KEY || "x"`, `add_argument("--token", default="x")`);
//!    what is compared with such a name or copied to it
//!    (`"x".equals(password)`, `strcpy(password, "x")`), or stands beside it in
//!    a test or a table (`assert_eq!(password, "x")`, `{"password", "x"}`); the
//!    literals in what a function or a property with such a name gives
//!    (`getPassword() { return f("x"); }`); what a call sets
//!    (`.withPassword("x")`), or takes at a known place (`login("bob", "x")`,
//!    `PASSWORD_AT`); and what the commands `openssl`, `curl`, `mysql` and
//!    `sshpass` (`-u a:x`, `-su a:x`, `--user=a:x`), a statement of SQL
//!    (`IDENTIFIED BY 'x'`) and the header of a server
//!    (`proxy_set_header X-Api-Key x`) take as one, also in a literal of
//!    another language, or in one in that (`sh("openssl enc -k \"x\"")`);
//! 4. literals in the arguments of a call that takes a key (`hmac.new("x"`,
//!    `jsonwebtoken.sign(p, "x"`), unless they name an algorithm, an encoding,
//!    a file or a setting;
//! 5. random-looking text of 16 or more characters: base64, base64url,
//!    base32, hexadecimal with and without separators, lists of byte values
//!    and of 32- and 64-bit words, also when quotes, casts, concatenation or
//!    escaped line ends split it; and a literal that looks random as a whole
//!    (base85, generated passwords).
//!
//! Rules 3 and 4 read code of any of the languages that AegisQ scans without
//! a parser. A finding on one line of a call over several is read with what
//! is open around that line ([`Context`]).
//!
//! Text made of algorithm names, words and sizes stays, since hiding the
//! algorithm of a finding would be a fault too: also when the result has a
//! secret name (`password = MessageDigest.getInstance("MD5")`).
//!
//! # Limits
//!
//! A short or word-like secret that nothing marks as one (rules 1 to 4) is
//! not recognised: `connect("tiger-lily")`, `password tiger-lily` in a
//! sentence, a key that only a comment calls one. Nor is one ordinary word that
//! names an algorithm too, in a call that takes a key (`AES.new("serpent"`).
//!
//! A bracket that is open for more than 200 lines counts as misread: a literal
//! that comes later in that call is shown, unless it looks random or has a
//! secret name of its own. A default counts only in the statement that reads the
//! setting: not in `x = getenv("API_KEY")` and `if not x: x = "tiger-lily"`.
//! What a function gives is read in languages with braces only, not in
//! `def get_password():` and `return "tiger-lily"` on the next line. There, all
//! its literals but names of algorithms and settings are masked, a label too.
//!
//! These forms with a secret name are not read, and a word-like secret in them
//! is shown:
//!
//! - branches and lists: `match password { "x" => ..`, `case "x":`,
//!   `["x"].includes(password)`, `Set.of("x").contains(password)`;
//! - tests without brackets: `expect(password).to eq "x"`,
//!   `assert_equal "x", password`;
//! - `password << "x"`, `password by lazy { "x" }`, `password = lambda: "x"`;
//! - a variable in a function that gives a secret:
//!   `getPassword() { h := f("x"); return h }`; and one whose name goes on after
//!   the secret, `getSecretKeySpec() { return f("x") }`;
//! - the name of a key, not of a password, before braces:
//!   `char signing_key[] = {"x"}`; `withKey("x")`; and a name with `with` in the
//!   middle outside a call, `loginWithToken = "x"`;
//! - a third literal beside the two of a pair, `{"password", "x", "y"}`, and a
//!   second one that reads like a name of code, `{"password", "tiger_lily"}`;
//! - a comment between the name and its bracket or brace, or a space there after
//!   one plain word: `HMAC (md, "x")`; `"password"to"x"` of Kotlin;
//! - literals without quotation marks: `q{x}` of Perl, here-documents,
//!   `#define PASSWORD x`; and what goes on on the next line after a backslash
//!   in a literal;
//! - text over lines: `- name: DB_PASSWORD` and then `value: x`, a block of YAML
//!   (`password: >-`), and in comments the lines after an empty one and those in
//!   `/* */`;
//! - `value="x"` before `key="Password"` or `name="password"` in a tag;
//! - a PIN of up to five digits without quotation marks (`--pin 1234`), which
//!   reads like a size; an option with a path (`--password /x`,
//!   `--password ~x`); `PWD={MySecret2024}`, which reads like a name;
//!   an escape in an escape but for `%25`, and one in octal or of HTML, also
//!   where it stands right before a key ID (`%00AKIA...`, `%E9AKIA...`);
//! - of SQL, `INSERT INTO users (password) VALUES ('x')`, and one
//!   plain word without quotation marks after `identified by` in small letters.
//!
//! [`safe_identifier`] reads a name as it is written, not what an escape in it
//! stands for. An escaped line end joins two literals as it does without the
//! escape, so a harmless one beside random bytes can be masked
//! (`"\x89PNG\x0D\x0A", "image/png"`).
//!
//! Of a command, only the options that the module knows are read: not those of
//! another program (`wget --http-passwd` is known by its name, `zip -P` is
//! not). `curl -u` shows two numbers (`1000:1000`, which `docker` takes for a
//! user), and a value that starts with `$` is a variable. A value without
//! quotation marks ends at `;`, `)` or an escaped quotation mark: of `-p
//! tiger\'lily`, and of `-p%20tiger%27lily` or `\u0027` in its place, the end
//! is shown. What follows a key ID of AWS after a dot is taken for a part of the
//! credential, also `.json`. Not read are a comment on the same line
//! between `-k` and its value, literals in more than four others, a command
//! whose quotation marks do not pair up, `-p` after `mysql` by a path that does
//! not end in `bin` (`../mysql`, `.\mysql.exe`), and a call with `"` in a
//! literal between backticks. A call that takes a user and a
//! password is known only if `PASSWORD_AT` has it (not `pymysql.connect`,
//! `load_cert_chain`, `UsmUserData`), and so is one on the result of another
//! call (`PBKDF2HMAC(..).derive(b"x")`). A salt or pepper that is hashed with
//! a value is shown: `md5('x' . $password)`. An apostrophe without its pair
//! earlier on a line turns text and code round. The salt in
//! `define('AUTH_SALT', 'x')` is no secret name. A UUID is shown unless
//! something marks it.
//!
//! `password_hash = "md5"` names an algorithm and stays, `password_hash = "x"`
//! is masked.
//!
//! Rule 5 misses some random text. Of 4000 random strings each, this share
//! was shown (the last three as a whole quoted literal; elsewhere in a text
//! their symbols split them, and only the pieces are judged):
//!
//! | Characters | 16 | 20 | 24 | 32 | 40 |
//! |---|---|---|---|---|---|
//! | hexadecimal | 0.03 % | 0 | 0 | 0 | 0 |
//! | base64, base64url | 1.8 % | 0.8 % | 0.2 % | 0.2 % | 0.1 % |
//! | base32 | 1.7 % | 0.4 % | 0.1 % | 0 | 0 |
//! | small letters and digits | 0.8 % | 0.2 % | 0 | 0 | 0 |
//! | small letters | 1.8 % | 1.3 % | 0.1 % | 0.1 % | 0 |
//! | Z85 | 22 % | 12 % | 5 % | 2 % | 1 % |
//! | base85 | 15 % | 9 % | 3 % | 1 % | 1 % |
//! | ascii85 | 22 % | 16 % | 7 % | 3 % | 2 % |
//!
//! The test `the_documented_limits_of_random_text_hold` measures it.

use std::borrow::Cow;
use std::cell::LazyCell;
use std::collections::HashSet;
use std::ops::Range;
use std::sync::LazyLock;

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
/// character (terminal escapes, line breaks), a bidirectional control, or a
/// character that shows nothing where it is not supported
/// (`Default_Ignorable_Code_Point` of Unicode, with the blank braille
/// pattern and the interlinear annotation marks).
pub fn is_unsafe_char(c: char) -> bool {
    c.is_control() || is_invisible(c)
}

/// [`is_unsafe_char`] without the control characters, which end a line or a
/// word; these do not, so they can stand inside one.
fn is_invisible(c: char) -> bool {
    matches!(c,
        '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}')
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
    safe_text(&mask_secrets(words_head(s, max.saturating_mul(4).max(MAX_READ))), max)
}

/// An untrusted identifier in which a hash or another random-looking part is
/// expected and no secret: the subject of a certificate, a package's version
/// or address. As [`safe_field`], but only rules 1 and 2 apply, so that two
/// identifiers stay two. In an address, the values of its query are masked
/// too, but for those that say which version is meant ([`PUBLIC_QUERY`]), and
/// so are random parts of its path that are no commit or digest.
pub fn safe_identifier(s: &str, max: usize) -> String {
    let head = words_head(s, max.saturating_mul(4).max(MAX_READ));
    let visible = Visible::of(head);
    let head = visible.text();
    let runs = runs(head);
    let mut spans = Vec::new();
    after_private_headers(head, &runs, &mut spans);
    known_tokens(head, &runs, true, &mut spans);
    known_tokens(head, &pieces(head, &runs), true, &mut spans);
    url_credentials(head, &mut spans);
    url_secrets(head, &runs, &mut spans);
    safe_text(&render(head, 0, &merged(spans)), max)
}

/// A note, warning or error message that may quote untrusted text: as
/// [`safe_name`], but it keeps `sha256:` digests, which name an image layer
/// or a policy file, and up to [`MAX_MESSAGE`] characters.
pub fn safe_message(s: &str) -> String {
    let head = words_head(s, MAX_MESSAGE * 4);
    safe_text(&mask(head, true), MAX_MESSAGE)
}

/// A warning of the form `path: message`. The path is shown as it is but for
/// unsafe characters, since a hash in a file's name is not a secret; the
/// message is a [`safe_message`].
pub fn safe_warning(s: &str) -> String {
    match s.split_once(": ") {
        // `sha256:...` is what a manifest gives as a digest, and no path.
        Some((path, message)) if !path.contains("://") && !path.contains("-----") && !path.starts_with("sha") => {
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
    excerpt(&[], s, start)
}

/// What is open at each place of a file: the call or the secret name that the
/// text there belongs to can stand many lines before it. Reads the file once,
/// for the first excerpt.
pub struct Context<'a> {
    s: &'a str,
    read: LazyCell<Vec<Around>, Box<dyn FnOnce() -> Vec<Around> + 'a>>,
}

/// A file as the rules read it, and what is open in it.
struct Around {
    /// The file without its invisible characters, and with plain spaces.
    text: Visible<'static>,
    places: Vec<Place>,
}

impl<'a> Context<'a> {
    pub fn new(s: &'a str) -> Self {
        Self::with(s, Vec::new())
    }

    /// [`Self::new`] for a file that can be read in other ways too, as one with
    /// parts that exclude each other: `others` are its text with blanks for what
    /// such a reading leaves out, so that all else is where it is in `s`. What
    /// is secret in one of the readings is masked.
    pub fn with(s: &'a str, others: Vec<&'a str>) -> Self {
        let read = move || std::iter::once(s).chain(others).map(Around::of).collect();
        Context { s, read: LazyCell::new(Box::new(read)) }
    }

    /// [`redact_from`] for a text that is, or was made from, the part of the
    /// file from byte `origin` on. Masks all that [`redact_from`] does, and
    /// the literals that what stands before `origin` marks as secret.
    pub fn redact(&self, shown: &str, origin: usize, start: usize) -> String {
        crate::clock::tick();
        // The rules read the text from here on.
        let from = clip_at(shown, start.min(shown.len()), CONTEXT);
        let at = boundary(self.s, (origin + from).min(self.s.len()));
        let mut before: Vec<String> = self.read.iter().map(|r| r.all_before(at)).collect();
        before.sort_unstable();
        before.dedup();
        excerpt(&before, shown, start)
    }
}

impl Around {
    fn of(s: &str) -> Around {
        let (text, gaps) = match Visible::of(s) {
            Visible::All(s) => (s.to_string(), Vec::new()),
            Visible::Some(text, gaps) => (text, gaps),
        };
        let text = plain_blanks(&text).unwrap_or(text);
        let text = plain_spaces(&text).unwrap_or(text);
        let mut reader = Reader::new(&text, true);
        reader.read(Pass::default());
        let places = reader.places.unwrap_or_default();
        Around { text: Visible::Some(text, gaps), places }
    }

    /// What stands before the place `at` of the file and decides on what is there.
    fn all_before(&self, at: usize) -> String {
        let at = self.text.place(at);
        self.before(at) + &self.property(at).unwrap_or_default() + &command_before(self.text.text(), at)
    }

    /// A text that opens what is open at `at`.
    fn before(&self, at: usize) -> String {
        let s = self.text.text();
        let Some(place) = self.places[..self.places.partition_point(|p| p.at <= at)].last() else { return String::new() };
        let mut before = place.before.clone();
        match &place.literal {
            Some((end, quote)) if at < *end => before.push_str(quote),
            // Both can be in the middle of a white space of several bytes.
            Some((end, _)) if at - end <= MAX_READ => before.push_str(&s[boundary(s, *end)..at]),
            None if !before.is_empty() && at - place.at <= MAX_READ => before.push_str(&s[boundary(s, place.at)..at]),
            _ => {}
        }
        before
    }

    /// The property, declared on a line before `at`, whose accessor is there:
    /// `get() = "x"`. Or the function whose body starts there: `{ return "x"; }`.
    fn property(&self, at: usize) -> Option<String> {
        let s = self.text.text();
        let lead: usize = s[at..].chars().take(64).take_while(|c| c.is_whitespace()).map(char::len_utf8).sum();
        let get = at + lead;
        if s[get..].starts_with('{') {
            let head = s[clip_at(s, at, 256)..at].trim_end();
            let line = &head[head.rfind('\n').map_or(0, |n| n + 1)..];
            return (!line.contains(['"', '\'', '`', '{', '}', ';'])).then(|| format!("{line}\n"));
        }
        s[get..].starts_with("get()").then_some(())?;
        let of = property_before(s, get + 3);
        (named_getter(of) != Named::No).then(|| format!("val {of} "))
    }
}

/// The excerpt of `s` from `start` on, where each text of `before` can stand
/// before `s`.
fn excerpt(before: &[String], s: &str, start: usize) -> String {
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
    let mut spans = secret_spans(read, false);
    for before in before.iter().filter(|b| !b.is_empty()) {
        let whole = secret_spans(&format!("{before}{read}"), false);
        let inside = whole.into_iter().filter(|r| r.end > before.len());
        spans.extend(inside.map(|r| r.start.saturating_sub(before.len())..r.end - before.len()));
        spans = merged(spans);
    }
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
        // GitHub looks for addresses and names (`a@b`, `@name`) after it has
        // taken the escapes out, but not in code.
        if c == '@' {
            let (first, last) = (!before.ends_with('@'), !s[i + 1..].starts_with('@'));
            out.push_str(if first { "`@" } else { "@" });
            out.push_str(if last { "`" } else { "" });
            before = &s[..=i];
            continue;
        }
        let escape = match c {
            '\\' | '`' | '*' | '_' | '[' | ']' | '(' | ')' | '<' | '>' | '#' | '!' | '|' | '~' | '&' => true,
            // GitHub makes a link of `https://…` and `www.…` alone.
            ':' => s[i..].starts_with("://"),
            '.' => before.len() >= 3 && before.as_bytes()[before.len() - 3..].eq_ignore_ascii_case(b"www"),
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

/// [`head`], and when it cuts a word, without the part that is left: it could
/// be the start of a secret, too short to be recognised.
fn words_head(s: &str, max: usize) -> &str {
    let head = head(s, max);
    if head.len() == s.len() {
        return s;
    }
    match head.trim_end_matches(is_run_char) {
        // One word: long enough to be recognised as it is.
        "" => head,
        words => words,
    }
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

fn boundary_before(s: &str, mut at: usize) -> usize {
    while !s.is_char_boundary(at) {
        at -= 1;
    }
    at
}

/// `s` with a space for each other blank of ASCII that ends no line (a tab, a
/// form feed), at the same places: the rules look for spaces between two words.
/// `None` if there is none.
fn plain_blanks(s: &str) -> Option<String> {
    let blank = |c: char| matches!(c, '\t' | '\u{b}' | '\u{c}');
    s.contains(blank).then(|| s.chars().map(|c| if blank(c) { ' ' } else { c }).collect())
}

/// `s` with ASCII spaces, as many as it has bytes, for each white space of
/// several bytes (U+00A0, U+3000), which languages allow between any two words
/// and the rules read as part of a word. `None` if there is none.
fn plain_spaces(s: &str) -> Option<String> {
    let wide = |c: char| c.len_utf8() > 1 && c.is_whitespace();
    if s.is_ascii() || !s.contains(wide) {
        return None;
    }
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if wide(c) {
            out.extend(std::iter::repeat_n(' ', c.len_utf8()));
        } else {
            out.push(c);
        }
    }
    Some(out)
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

/// A text without its invisible characters, which could split a secret in
/// parts too short to be recognised, and where they stood.
enum Visible<'a> {
    /// There are none.
    All(&'a str),
    /// The text, and for each character left out the length of the text
    /// before it and the bytes left out up to there, itself included.
    Some(String, Vec<(usize, usize)>),
}

impl<'a> Visible<'a> {
    fn of(s: &'a str) -> Self {
        if s.is_ascii() || !s.contains(is_invisible) {
            return Visible::All(s);
        }
        let (mut out, mut gaps, mut gone) = (String::with_capacity(s.len()), Vec::new(), 0);
        for c in s.chars() {
            if is_invisible(c) {
                gone += c.len_utf8();
                gaps.push((out.len(), gone));
            } else {
                out.push(c);
            }
        }
        Visible::Some(out, gaps)
    }

    fn text(&self) -> &str {
        match self {
            Visible::All(s) => s,
            Visible::Some(s, _) => s,
        }
    }

    /// The place in [`Self::text`] of the place `at` of the whole text.
    fn place(&self, at: usize) -> usize {
        let Visible::Some(text, gaps) = self else { return at };
        // Each gap ends, in the whole text, where the two numbers add up to.
        let gone = gaps[..gaps.partition_point(|g| g.0 + g.1 <= at)].last().map_or(0, |g| g.1);
        boundary(text, at.saturating_sub(gone).min(text.len()))
    }

    /// The range of the whole text that `r` of [`Self::text`] is from.
    fn whole(&self, r: Range<usize>) -> Range<usize> {
        let Visible::Some(_, gaps) = self else { return r };
        // A gap at the start of the range is before it, one at its end after.
        let before = |n: usize| n.checked_sub(1).map_or(0, |i| gaps[i].1);
        let start = r.start + before(gaps.partition_point(|g| g.0 <= r.start));
        let end = r.end + before(gaps.partition_point(|g| g.0 < r.end));
        start..end.max(start)
    }
}

/// A character of base64, base64url, hexadecimal or an identifier. `=` ends
/// a run, except as padding ([`runs`]).
fn is_run_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '-' | '_')
}

fn is_run_byte(b: u8) -> bool {
    is_run_char(char::from(b))
}

/// A text with what its escapes stand for, as the one who gets it reads it:
/// `password%3Dx`, `\u0022token\u0022\u003a\u0022x\u0022`.
struct Decoded {
    text: String,
    /// Each escape: where it stands in the text, and where in the whole one.
    escapes: Vec<(Range<usize>, Range<usize>)>,
    /// Whether one of them is a quotation mark.
    quotes: bool,
}

impl Decoded {
    /// `None` if `s` has no escape. A quotation mark is escaped in the text, or
    /// `|` with `sign`.
    fn of(s: &str, sign: bool) -> Option<Decoded> {
        let b = s.as_bytes();
        if !b.iter().any(|c| matches!(c, b'%' | b'\\')) {
            return None;
        }
        let (mut text, mut escapes) = (String::with_capacity(s.len()), Vec::new());
        let (mut from, mut at, mut quotes) = (0, 0, false);
        while at < b.len() {
            let Some((c, len)) = matches!(b[at], b'%' | b'\\').then(|| character(b, at)).flatten() else {
                // A backslash before a backslash is no part of an escape after it.
                at += 1;
                continue;
            };
            text.push_str(&s[from..at]);
            let start = text.len();
            // A quotation mark is not the end of the literal that it is in.
            let quote = matches!(c, '"' | '\'');
            quotes |= quote;
            if quote && !sign && !text.ends_with('\\') {
                text.push('\\');
            }
            text.push(match c {
                _ if quote && sign => '|',
                // As in `unescaped`: in a path only its random part is the secret.
                '+' => '/',
                c => c,
            });
            escapes.push((start..text.len(), at..at + len));
            at += len;
            from = at;
        }
        text.push_str(&s[from..]);
        (!escapes.is_empty()).then_some(Decoded { text, escapes, quotes })
    }

    /// The range of the whole text that `r` of the text is from: of an escape,
    /// all of it.
    fn whole(&self, r: Range<usize>) -> Range<usize> {
        // The last escape that starts before `at`.
        let before = |at: usize| self.escapes[..self.escapes.partition_point(|(text, _)| text.start < at)].last();
        let start = before(r.start).map_or(r.start, |(text, whole)| match r.start.checked_sub(text.end) {
            Some(after) => whole.end + after,
            None => whole.start,
        });
        let end = before(r.end).map_or(r.end, |(text, whole)| whole.end + r.end.saturating_sub(text.end));
        start..end.max(start)
    }
}

/// The character that the escape at byte `at` of `b` stands for, and how long
/// that escape is: `%3D` of an address, once more escaped or not (`%253D`), and
/// `\u003d`, `\x3d` and `\/` of a literal. Only of ASCII that can be seen, and
/// white space.
fn character(b: &[u8], at: usize) -> Option<(char, usize)> {
    let digits = |from: usize| {
        let digit = |i: usize| b.get(i).and_then(|c| char::from(*c).to_digit(16));
        let c = u8::try_from(digit(from)? * 16 + digit(from + 1)?).ok()?;
        match c {
            b' '..=b'~' => Some(char::from(c)),
            b'\t' | b'\n' | b'\r' => Some(if c == b'\t' { ' ' } else { '\n' }),
            _ => None,
        }
    };
    let space = |i: Option<usize>| i.and_then(|i| b.get(i)).is_none_or(u8::is_ascii_whitespace);
    match &b[at..] {
        [b'%', b'2', b'5', ..] if digits(at + 3).is_some() => Some((digits(at + 3)?, 5)),
        // `%64x` and `%20s` are formats, if nothing goes on that can be a value:
        // `--password%20s!lver`.
        [b'%', b'1'..=b'9', b'0'..=b'9', b's' | b'd' | b'x' | b'X' | b'u', rest @ ..]
            if !matches!(b[at + 1..at + 3], [b'2', b'2' | b'7'] | [b'4', b'0']) && ends_format(rest) =>
        {
            None
        }
        // `%3d of %3d` is a format of numbers.
        [b'%', ..] => digits(at + 1).filter(|_| !space(at.checked_sub(1)) || !space(Some(at + 3))).map(|c| (c, 3)),
        [b'\\', b'/', ..] => Some(('/', 2)),
        [b'\\', b'x', ..] => digits(at + 2).map(|c| (c, 4)),
        [b'\\', b'u' | b'U', b'0', b'0', ..] => digits(at + 4).map(|c| (c, 6)),
        _ => None,
    }
}

/// Whether `rest` can come after a format: white space, a quotation mark that
/// ends a literal or the end, also after signs that end a part of a text
/// (`%20s, `, `%64x).`).
fn ends_format(rest: &[u8]) -> bool {
    let n = rest.iter().take_while(|c| b".,;:)]}|".contains(c)).count();
    match &rest[n..] {
        [] => true,
        // `--password%20s"lver"` goes on.
        [b'"' | b'\'' | b'`', next, ..] => next.is_ascii_whitespace() || b".,;:)]}|%+\"'`\\".contains(next),
        [b'%' | b'\\', ..] => n > 0,
        [c, ..] => c.is_ascii_whitespace() || matches!(c, b'"' | b'\'' | b'`'),
    }
}

/// The byte ranges of `s` that hold a secret, in order and disjoint. All
/// ends are next to ASCII characters or at a literal's quote, so they are
/// character boundaries. Linear in the length of `s`.
fn secret_spans(s: &str, keep_digests: bool) -> Vec<Range<usize>> {
    let written = written_spans(s, keep_digests);
    let mut read = Vec::new();
    // Once more with a sign for each quotation mark: a password that has one can
    // look random with it only.
    for sign in [false, true] {
        let Some(decoded) = Decoded::of(s, sign) else { break };
        read.extend(written_spans(&decoded.text, keep_digests).into_iter().map(|r| {
            let whole = decoded.whole(r.clone());
            // Padding after what is a value without it can stay.
            let padding = decoded.escapes.binary_search_by_key(&r.end, |(text, _)| text.end).ok();
            let padding = padding.map(|e| decoded.escapes[e].1.start).filter(|_| decoded.text[..r.end].ends_with('='));
            let ends = |at: &usize| written.binary_search_by_key(at, |w| w.end).is_ok_and(|w| written[w].start <= whole.start);
            whole.start..padding.filter(ends).unwrap_or(whole.end)
        }));
        if !decoded.quotes {
            break;
        }
    }
    merged(written.into_iter().chain(read).collect())
}

/// [`secret_spans`] of the text as it is written.
fn written_spans(s: &str, keep_digests: bool) -> Vec<Range<usize>> {
    let visible = Visible::of(s);
    let mut shown = Vec::new();
    if let Visible::Some(..) = visible {
        // In the excerpt a space stands for such a character, so what follows
        // it is read alone too.
        let runs = runs(s);
        known_tokens(s, &runs, false, &mut shown);
        random_runs(s, &runs, keep_digests, &mut shown);
        let pieces = pieces(s, &runs);
        known_tokens(s, &pieces, false, &mut shown);
        random_runs(s, &pieces, keep_digests, &mut shown);
    }
    let s = visible.text();
    let mut spans = Vec::new();
    // Every rule needs one of these: most names have none and stop here.
    if s.len() < 4 {
        return spans;
    }
    let runs = runs(s);
    after_private_headers(s, &runs, &mut spans);
    random_runs(s, &runs, keep_digests, &mut spans);
    long_hex(s, &runs, &mut spans);
    let pieces = pieces(s, &runs);
    random_runs(s, &pieces, keep_digests, &mut spans);
    byte_lists(s, &mut spans);
    let blanks = plain_blanks(s);
    let s = blanks.as_deref().unwrap_or(s);
    known_tokens(s, &runs, false, &mut spans);
    known_tokens(s, &pieces, false, &mut spans);
    url_credentials(s, &mut spans);
    url_secrets(s, &runs, &mut spans);
    named_values(s, &mut spans);
    template_defaults(s, &mut spans);
    code_literals(s, &mut spans);
    if let Some(inner) = escaped_quotes(s) {
        let mut inside = Vec::new();
        named_values(&inner, &mut inside);
        code_literals(&inner, &mut inside);
        let b = s.as_bytes();
        let ends = plain_quotes(b);
        let literals = plain_literals(b, &ends);
        spans.extend(inside.into_iter().map(|r| {
            // A literal in a literal ends with it: `"a\"b"; md5(x)`.
            let quote = r.start.checked_sub(1).and_then(|q| ends.iter().position(|(c, _)| *c == inner.as_bytes()[q]));
            let end = quote.map_or(r.end, |q| {
                let at = &ends[q].1;
                at.get(at.partition_point(|e| *e < r.start)).map_or(r.end, |e| r.end.min(*e))
            });
            // And with one of the other kind that it stands in: `"a\'b"; md5(x)`.
            // Between two `'`, which can be apostrophes, only if it has no end of
            // its own.
            let open = quote.is_some() && inner.as_bytes().get(r.end) != inner.as_bytes().get(r.start - 1);
            let around = literals[..literals.partition_point(|l| l.start < r.start)].last().filter(|l| r.start <= l.end);
            let around = around.filter(|l| quote.is_some() && (open || b[l.end] == b'"'));
            let end = around.map_or(end, |l| {
                // Of `'{"a": "b\'", "c": 1}'` the inner one.
                let double = &ends[0].1;
                let next = double.partition_point(|q| *q < r.start);
                let inner = b[l.end] == b'\'' && (next - double.partition_point(|q| *q < l.start)) % 2 == 1;
                end.min(double.get(next).copied().filter(|_| inner).unwrap_or(l.end)).min(l.end)
            });
            // The backslash of the closing quote is no part of the value.
            r.start..end - b[r.start..end].iter().rev().take_while(|c| **c == b'\\').count()
        }));
    }
    command_values(s, false, &mut spans);
    inner_values(s, &mut spans);
    if let Some(plain) = plain_spaces(s) {
        let mut inside = Vec::new();
        named_values(&plain, &mut inside);
        code_literals(&plain, &mut inside);
        command_values(&plain, false, &mut inside);
        inner_values(&plain, &mut inside);
        spans.extend(inside.into_iter().map(|r| boundary_before(s, r.start)..boundary(s, r.end)));
    }
    let b = s.as_bytes();
    for r in &mut spans {
        // The backslash of an escaped quote after it is no part of a value.
        if matches!(b.get(r.end), Some(b'"' | b'\'')) && r.len() > 1 && b[r.end - 1] == b'\\' && b[r.end - 2] != b'\\' {
            r.end -= 1;
        }
    }
    merged(spans.into_iter().map(|r| visible.whole(r)).chain(shown).collect())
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

/// The length of an escaped `+`, `/` or `=` of base64 at the start of `b`: as
/// JSON may write it (`\/`, `\u002b`), or an address (`%2B`).
fn escaped(b: &[u8]) -> usize {
    let hex = |b: &[u8]| matches!(b, [b'2', b'b' | b'B' | b'f' | b'F'] | [b'3', b'd' | b'D']);
    match b {
        [b'\\', b'/', ..] => 2,
        [b'%', x, y, ..] if hex(&[*x, *y]) => 3,
        [b'\\', b'u' | b'U', b'0', b'0', x, y, ..] if hex(&[*x, *y]) => 6,
        _ => 0,
    }
}

/// A run without its escapes: `/` for each ([`escaped`]).
fn unescaped(run: &str) -> String {
    let b = run.as_bytes();
    let (mut out, mut i) = (String::with_capacity(run.len()), 0);
    while i < b.len() {
        let n = escaped(&b[i..]);
        out.push(if n > 0 { '/' } else { char::from(b[i]) });
        i += n.max(1);
    }
    out
}

/// The runs of [`is_run_char`] in `s`, each with its `=` padding. What
/// [`escaped`] finds is part of a run.
fn runs(s: &str) -> Vec<Range<usize>> {
    let b = s.as_bytes();
    let (mut out, mut i) = (Vec::new(), 0);
    while i < b.len() {
        // The letter of an escaped line end is not the start of a run, unless
        // a token starts there (`\r8_…`).
        if b[i] == b'\\' {
            let slashes = b[i..].iter().take_while(|&&c| c == b'\\').count();
            i += slashes;
            let token = || TOKEN_PREFIXES.iter().any(|(p, _)| b[i..].starts_with(p.as_bytes()));
            if matches!(b.get(i), Some(b'n' | b'r' | b't')) && !token() {
                i += 1;
            }
            continue;
        }
        if !is_run_byte(b[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < b.len() {
            i += match escaped(&b[i..]) {
                0 if !is_run_byte(b[i]) => break,
                n => n.max(1),
            };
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

/// The parts of the runs that have escapes in them, or start in one, between
/// those: each is judged by itself too, since `%3d` after a value, or a path in an
/// address before it, must not decide on it.
fn pieces(s: &str, runs: &[Range<usize>]) -> Vec<Range<usize>> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    for r in runs {
        let mut from = r.start + lead(b, r);
        let mut at = from;
        while at < r.end {
            let n = escaped(&b[at..]);
            if n > 0 && from < at {
                out.push(from..at);
            }
            at += n.max(1);
            if n > 0 {
                from = at;
            }
        }
        // Without escapes it is the run.
        if from > r.start && from < r.end {
            out.push(from..r.end);
        }
    }
    out
}

/// How much of the start of the run `r` is of an escape whose sign, which is no
/// part of a run, stands before it.
fn lead(b: &[u8], r: &Range<usize>) -> usize {
    r.start.checked_sub(1).map_or(0, |sign| escaped(&b[sign..]).saturating_sub(1)).min(r.len())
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

/// The key prefixes of the AI providers that AI discovery recognises. Its
/// patterns (`aegisq_discovery::ai::credentials`) and [`mask_secrets`] are
/// made from these same constants, so a key that is reported is masked too.
pub mod ai_keys {
    pub const ANTHROPIC: &str = "sk-ant-";
    pub const OPENAI: [&str; 3] = ["sk-proj-", "sk-svcacct-", "sk-admin-"];
    pub const OPENAI_LEGACY: &str = "sk-";
    pub const HUGGINGFACE: &str = "hf_";
    pub const GROQ: &str = "gsk_";
    pub const REPLICATE: &str = "r8_";
    pub const GOOGLE: &str = "AIza";
}

/// Prefixes of API keys and tokens, with whether what follows may only be
/// masked when it does not read as words (`sk-ssh-ed25519` is a key type).
const TOKEN_PREFIXES: &[(&str, bool)] = &[
    (ai_keys::ANTHROPIC, false),
    (ai_keys::OPENAI[0], false),
    (ai_keys::OPENAI[1], false),
    (ai_keys::OPENAI[2], false),
    ("sk-or-", false),
    (ai_keys::OPENAI_LEGACY, true),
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
    (ai_keys::GOOGLE, true),
    ("GOCSPX-", false),
    ("ya29", true),
    ("npm_", true),
    ("pypi-", true),
    (ai_keys::HUGGINGFACE, true),
    (ai_keys::GROQ, true),
    (ai_keys::REPLICATE, true),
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
/// the parts after a dot. In an `identifier` a word is a credential of HTTP
/// only when it says so (`Authorization`).
fn known_tokens(s: &str, runs: &[Range<usize>], identifier: bool, spans: &mut Vec<Range<usize>>) {
    let b = s.as_bytes();
    let mut i = 0;
    // What is left of a run after a token whose length is known.
    let mut rest: Option<Range<usize>> = None;
    while rest.is_some() || i < runs.len() {
        let r = rest.take().unwrap_or_else(|| {
            i += 1;
            runs[i - 1].clone()
        });
        // A key can follow a path, an operator or a name inside its run
        // (`/sk-…`, `1.0.0-hf_…`), however deep the path is.
        let text = &s[r.clone()];
        let hit = std::iter::once(0)
            .chain(text.match_indices(['/', '+', '-', '_']).map(|(k, _)| k + 1))
            .find(|&k| TOKEN_PREFIXES.iter().any(|(p, words)| is_token(s, &text[k..], r.end, p, *words)));
        let bearer = || {
            let before = s[..r.start].trim_end_matches(' ');
            let scheme = ["bearer", "basic"].into_iter().find(|w| {
                before.len() >= w.len()
                    && before.is_char_boundary(before.len() - w.len())
                    && before[before.len() - w.len()..].eq_ignore_ascii_case(w)
            });
            scheme.is_some_and(|w| {
                before.len() < r.start
                    && r.len() >= 6
                    && (text.contains(|c: char| c.is_ascii_digit()) || text.ends_with('='))
                    && ((w == "bearer" && !identifier) || of_authorization(&before[..before.len() - w.len()], identifier))
            })
        };
        let Some(k) = hit.or_else(|| bearer().then_some(0)) else { continue };
        // A key ID of AWS ends where it does, unless it is the start of what
        // `Bearer` says is a token, or of one with parts after a dot.
        let aws = hit.is_some() && ["AKIA", "ASIA"].iter().any(|p| text[k..].starts_with(p));
        let of_bearer = aws && bearer();
        let id = r.start + k + 20;
        if aws && !of_bearer && id < r.end {
            spans.push(r.start + k..id);
            rest = Some(id..r.end);
            continue;
        }
        let k = if of_bearer { 0 } else { k };
        let mut end = r.end;
        while i < runs.len() && runs[i].start == end + 1 && b[end] == b'.' && runs[i].len() >= 4 {
            end = runs[i].end;
            i += 1;
        }
        spans.push(r.start + k..end);
    }
}

/// Whether `before`, the text before `Basic` or `Bearer`, makes it the scheme
/// of a credential and no word of a name: `CN=Acme Basic Server2023 CA`.
/// `strict`: only after a name that says so.
fn of_authorization(before: &str, strict: bool) -> bool {
    let before = &before[clip_at(before, before.len(), 64)..];
    let name = before.trim_end_matches([' ', '"', '\'', '`', '\\', ':', '=', '>', ',', '(', '[', ']']);
    let name = last_name(name);
    if name.to_ascii_lowercase().contains("auth") {
        return true;
    }
    // The attributes of a certificate's subject (RFC 4514, RFC 5280).
    let of_subject = ["CN", "O", "OU", "L", "ST", "S", "C", "DC", "UID", "SN", "GN", "SERIALNUMBER", "EMAILADDRESS", "STREET", "T"];
    let given = before.trim_end().ends_with([':', '=']) && !of_subject.contains(&name.to_ascii_uppercase().as_str());
    !strict && (given || before.ends_with(['"', '\'', '`']))
}

/// From this length on, what follows `eyJ` is a token whatever it reads like.
/// So the cost of [`is_token`] has a limit, and a run with a prefix after
/// every slash stays linear.
const LONG: usize = 128;

fn is_token(s: &str, text: &str, end: usize, prefix: &str, words: bool) -> bool {
    let Some(rest) = text.strip_prefix(prefix) else { return false };
    // `SG.`, `hvs.`, `ya29.` and a JSON web token go on after a dot.
    if matches!(prefix, "SG" | "hvs" | "hvb" | "ya29") {
        return rest.is_empty() && s[end..].strip_prefix('.').is_some_and(|t| t.chars().take_while(|c| is_run_char(*c)).count() >= 16);
    }
    if prefix == "eyJ" {
        return rest.len() >= 8 && (rest.len() >= LONG || !is_words(rest));
    }
    // An AWS access key ID is capitals and digits, and nothing more. The date
    // and the region can stand after it.
    if matches!(prefix, "AKIA" | "ASIA") {
        let id = rest.bytes().take_while(u8::is_ascii_alphanumeric).take(17);
        return id.clone().count() == 16 && id.into_iter().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit());
    }
    rest.len() >= if words { 16 } else { 8 } && !(words && rest.len() < 30 && is_words(rest))
}

/// Whether an address ends before `c`.
fn ends_address(c: char) -> bool {
    c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '`' | '<' | '>')
}

/// Where the text without white space or quotes that goes up to `at` starts.
/// What stands before it can have more than one byte (U+00A0, U+3000).
fn address_start(s: &str, at: usize) -> usize {
    let from = clip_at(s, at, 256);
    from + s[from..at].rmatch_indices(|c: char| ends_address(c) || c == '=').next().map_or(0, |(i, c)| i + c.len())
}

/// Rule 2, second part: `scheme://user:password@host`, and a long user name
/// alone, which is a token (`https://ghp_…@github.com`). Also the forms of
/// database drivers that have no scheme (`user:password@tcp(host)`).
fn url_credentials(s: &str, spans: &mut Vec<Range<usize>>) {
    let ends = ends_address;
    let mut from = 0;
    // The end of the address, and the last `@` in it: they hold for an
    // address inside an address as well.
    let (mut end, mut last_at) = (0, None);
    while let Some(at) = s[from..].find("://").map(|i| i + from + 3) {
        if at > end {
            end = at + s[at..].find(ends).unwrap_or(s.len() - at);
            last_at = s[at..end].rfind('@').map(|i| i + at);
        }
        let len = s[at..end].find('/').unwrap_or(end - at);
        if let Some(user) = s[at..at + len].rfind('@') {
            let info = &s[at..at + user];
            if info.contains(':') || info.contains("%3") || info.len() >= 16 {
                spans.push(at..at + user);
            }
        } else if let Some(colon) = s[at..at + len].find(':') {
            // A password with a `/`, which should be written `%2F`. After a
            // host there is a port and nothing but digits.
            let port = s[at + colon + 1..at + len].bytes().all(|c| c.is_ascii_digit());
            if let Some(user) = last_at.filter(|&u| u > at && !port) {
                spans.push(at..user);
            }
        }
        from = at + len;
    }
    for driver in ["@tcp(", "@unix(", "@udp("] {
        for (at, _) in s.match_indices(driver) {
            let start = address_start(s, at);
            if let Some(colon) = s[start..at].find(':') {
                spans.push(start + colon + 1..at);
            }
        }
    }
    // The short form of the same driver, `user:password@/db`.
    let name = |user: &str| !user.is_empty() && user.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.' | b'%'));
    for (at, _) in s.match_indices("@/") {
        let start = address_start(s, at);
        // The name of a database ends the address, or a `?` follows it.
        let database = s[at + 2..].find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '$')));
        if database.is_some_and(|n| !s[at + 2 + n..].starts_with(|c| ends(c) || matches!(c, '?' | ',' | ';' | ')'))) {
            continue;
        }
        if let Some((user, password)) = s[start..at].split_once(':') {
            // `//` can be a comment, or an address without its scheme.
            if name(user.trim_start_matches('/')) && !password.is_empty() && !password.starts_with('/') {
                spans.push(at - password.len()..at);
            }
        }
    }
    // An address without its scheme, `"//user:password@host"`.
    for (at, slashes) in s.match_indices("//") {
        let at = at + slashes.len();
        if !s[..at - slashes.len()].ends_with(['"', '\'', '`', '=', '(']) {
            continue;
        }
        let rest = &s[at..boundary(s, s.len().min(at + 256))];
        let rest = &rest[..rest.find(|c| ends(c) || c == '/').unwrap_or(rest.len())];
        if let Some((user, password)) = rest.rfind('@').and_then(|end| rest[..end].split_once(':')) {
            if name(user) && !password.is_empty() {
                let start = at + user.len() + 1;
                spans.push(start..start + password.len());
            }
        }
    }
    for (at, scheme) in s.match_indices(":thin:") {
        let start = at + scheme.len();
        let account = &s[start..boundary(s, s.len().min(start + 256))];
        if let (Some(slash), Some(end)) = (account.find('/'), account.find('@')) {
            if slash + 1 < end && !account[..end].contains(ends) {
                spans.push(start + slash + 1..start + end);
            }
        }
    }
}

/// Parameters of an address that say which version is meant, or what is in
/// it, and hold no secret.
const PUBLIC_QUERY: &[&str] = &[
    "arch",
    "branch",
    "checksum",
    "classifier",
    "commit",
    "distro",
    "egg",
    "ext",
    "extension",
    "file",
    "filename",
    "format",
    "hash",
    "integrity",
    "md5",
    "name",
    "package",
    "path",
    "lang",
    "limit",
    "offset",
    "order",
    "page",
    "platform",
    "protocol",
    "q",
    "query",
    "ref",
    "release",
    "rev",
    "revision",
    "search",
    "semver",
    "sha1",
    "sha256",
    "sha512",
    "subdirectory",
    "subdir",
    "tag",
    "target",
    "type",
    "v",
    "version",
    "workspace",
];

/// The values of an address's query and fragment, and the random parts of its
/// path. A commit or a digest stays, and so do the name of an algorithm and
/// what stands for a value (`${KEY}`).
fn url_secrets(s: &str, runs: &[Range<usize>], spans: &mut Vec<Range<usize>>) {
    let digest = |p: &str| p.len() >= 40 && p.bytes().all(|c| c.is_ascii_hexdigit());
    let shown = |name: &str, value: &str| {
        let names = || value.contains(|c: char| c.is_ascii_alphabetic()) && is_algorithm_text(value) && !is_plain_text(value);
        PUBLIC_QUERY.contains(&name.to_ascii_lowercase().as_str()) || is_template(value) || (named_secret(name) == Named::No && names())
    };
    let mut from = 0;
    while let Some(at) = s[from..].find("://").map(|i| i + from + 3) {
        // An apostrophe can be part of an address, unless one opens it.
        let scheme =
            s[..at - 3].bytes().rev().take(32).take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.')).count();
        let quoted = s[..at - 3 - scheme].ends_with('\'');
        let ends = |c: char| c.is_whitespace() || c.is_control() || matches!(c, '"' | '`' | '<' | '>') || (quoted && c == '\'');
        let end = at + s[at..].find(ends).unwrap_or(s.len() - at);
        from = end;
        // The backslash of an escaped quote is no part of it.
        let end = at + s[at..end].trim_end_matches('\\').len();
        let path = at + s[at..end].find(['?', '#']).unwrap_or(end - at);
        // The slashes before the host are part of its run.
        for r in &runs[runs.partition_point(|r| r.end <= at)..] {
            if r.start >= path {
                break;
            }
            let mut start = r.start.max(at);
            for part in s[start..r.end].split('/') {
                if part.len() >= MIN_RANDOM && !digest(part) && is_random(part) {
                    spans.push(start..start + part.len());
                }
                start += part.len() + 1;
            }
        }
        let mut start = path;
        for part in s[path..end].split(['?', '#', '&', ';']) {
            // Where `part` is: each is one separator after the one before it.
            let here = start;
            start += part.len() + 1;
            match part.split_once('=') {
                Some((name, value)) if !value.is_empty() && !shown(name, value) => {
                    spans.push(here + name.len() + 1..here + part.len());
                }
                None if !digest(part) && is_random(part) => spans.push(here..here + part.len()),
                _ => {}
            }
        }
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
/// Last words of a name that say how its value is written. It is the secret
/// all the same: `keyBytes`, `AES_KEY_HEX`, `key_b64`.
const FORM_WORDS: &[&str] = &["hex", "b64", "base64", "bytes", "material", "raw"];
/// Last words that say that the value is made from the secret, or how: it can
/// name an algorithm (`password_hash = "md5"`), and is a secret otherwise.
const HASH_WORDS: &[&str] = &["hash", "hashes", "digest", "scheme", "schemes", "hasher", "hashers"];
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
    "encryption",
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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
enum Named {
    #[default]
    No,
    /// `key`, or a JWK member: a literal that only names an algorithm stays.
    Key,
    Secret,
}

/// Parts of which every secret name has one: most names have none, and are
/// done with before they are split into words.
const SECRET_PARTS: &[&str] =
    &["key", "pass", "pw", "psk", "secret", "token", "credential", "mnemonic", "seed", "pin", "auth", "cookie", "pepper"];

fn named_secret(name: &str) -> Named {
    if JWK_PRIVATE.contains(&name) {
        return Named::Key;
    }
    let lower = name.to_ascii_lowercase();
    if !SECRET_PARTS.iter().any(|p| lower.contains(p)) {
        return Named::No;
    }
    let bare = FORM_WORDS.iter().find_map(|w| lower.strip_suffix(w)).map(|rest| name[..rest.len()].trim_end_matches(['_', '-', '.']));
    match bare.map_or(Named::No, named_words) {
        Named::No => named_words(name),
        named => named,
    }
}

/// [`named_secret`] by the words of the name alone.
fn named_words(name: &str) -> Named {
    let words = name_words(name);
    let Some(last) = words.iter().rev().find(|w| !w.bytes().all(|b| b.is_ascii_digit())) else { return Named::No };
    // `TLS_RSA_WITH_SEED_CBC_SHA` is a cipher suite.
    if ABOUT_WORDS.contains(&last.as_str()) || words.iter().any(|w| w == "with") {
        return Named::No;
    }
    let flat = words.concat();
    if matches!(last.as_str(), "pw" | "psk")
        || words.iter().any(|w| SECRET_WORDS.contains(&w.as_str()))
        || ["password", "passwd", "secret", "apikey"].iter().any(|w| flat.contains(w))
    {
        return Named::Secret;
    }
    // `storepass`, `keypass`, `CURLOPT_USERPWD`.
    let no_password = ["bypass", "compass", "encompass", "surpass", "trespass"];
    let short = ["userpwd", "dbpwd", "keypwd", "storepwd", "adminpwd", "rootpwd"];
    if (last.ends_with("pass") && !no_password.contains(&last.as_str())) || short.contains(&last.as_str()) {
        return Named::Secret;
    }
    let key = matches!(last.as_str(), "key" | "keys") || last.ends_with("key");
    if key && !words.iter().any(|w| OPEN_KEY_WORDS.contains(&w.as_str())) && !["publickey", "pubkey"].iter().any(|w| flat.ends_with(w)) {
        return Named::Key;
    }
    Named::No
}

/// [`named_secret`] for a call or an argument, `withPassword("...")` and
/// `loginWithToken("...")`: what is after `with` is what it takes. The type
/// `SignInWithPasswordCredentials` and `NO_TPM_WITH_PASSPHRASE` are neither.
fn named_call(name: &str) -> Named {
    let words = name_words(name);
    let Some(n) = words.iter().position(|w| w == "with") else { return named_secret(name) };
    let what = words[n + 1..].join("_");
    let given = n == 0 || words[n + 1..].iter().any(|w| is_sure(w) || matches!(w.as_str(), "token" | "credentials" | "api"));
    if given && !what.starts_with("no_") && name.contains(|c: char| c.is_ascii_lowercase()) {
        named_secret(&what)
    } else {
        Named::No
    }
}

/// Whether `name` is that of what was made from a secret, see [`HASH_WORDS`].
fn says_hash(name: &str) -> bool {
    name_words(name).last().is_some_and(|w| HASH_WORDS.contains(&w.as_str()))
}

/// The words that tell the key of an algorithm from one of a map.
const CRYPTO_KEY_WORDS: &[&str] =
    &["api", "secret", "private", "signing", "encryption", "master", "hmac", "aes", "session", "shared", "signature", "jwt"];

/// What the function `name` gives, when all it does is to give a secret:
/// `getPassword`, `defaultApiKey`, but not `validatePassword`.
fn named_getter(name: &str) -> Named {
    let name = name.strip_suffix("Async").or_else(|| name.strip_suffix("Sync")).unwrap_or(name);
    let named = named_region(name);
    if named == Named::No || name.len() > 64 {
        return Named::No;
    }
    let words = name_words(name);
    let gets = ["get", "default", "load", "read", "fetch", "my"];
    let words = &words[usize::from(words.first().is_some_and(|w| gets.contains(&w.as_str())))..];
    let noun =
        words.last().is_some_and(|w| w == "key" || w == "psk" || SECRET_WORDS.contains(&w.as_str()) || FORM_WORDS.contains(&w.as_str()));
    let does = [
        "check", "validate", "verify", "hash", "encrypt", "decrypt", "reset", "change", "update", "forgot", "set", "has", "is", "show",
        "on", "handle", "compare", "confirm", "test", "require", "ask", "prompt", "delete", "remove", "parse", "format", "mask", "invalid",
        "no",
    ];
    // `getKey` and `cacheKey` can be those of a map, and `getToken` that of a
    // parser.
    let sure = if named == Named::Secret { is_sure(name) } else { words.iter().any(|w| CRYPTO_KEY_WORDS.contains(&w.as_str())) };
    if noun && sure && !words.first().is_some_and(|w| does.contains(&w.as_str())) {
        named
    } else {
        Named::No
    }
}

/// The property whose accessor `get` ends at `at`: `val password: String get`.
/// Empty for any other `get`.
fn property_before(s: &str, at: usize) -> &str {
    let head = &s[clip_at(s, at, 160)..at];
    let word = |w: &str| head.rfind(w).filter(|i| head[..*i].chars().next_back().is_none_or(char::is_whitespace)).map(|i| i + w.len());
    let Some(name) = word("val ").max(word("var ")) else { return "" };
    let rest = head[name..].trim_start();
    let end = rest.find(|c: char| !(c.is_alphanumeric() || c == '_')).unwrap_or(rest.len());
    // Only a type can stand between them.
    let typed =
        rest[end..].chars().all(|c| c.is_alphanumeric() || c.is_whitespace() || matches!(c, '_' | ':' | '?' | '.' | '<' | '>' | ','));
    if typed {
        &rest[..end]
    } else {
        ""
    }
}

/// Whether the constant `name` says which secret the argument after it is:
/// `CURLOPT_PASSWORD`, and not `ERR_BAD_PASSWORD`.
fn is_secret_constant(name: &str) -> bool {
    let no_value = ["err", "error", "e", "invalid", "wrong", "missing", "bad", "incorrect", "empty", "no", "not", "msg", "message"];
    name.bytes().any(|c| c.is_ascii_uppercase())
        && !name.bytes().any(|c| c.is_ascii_lowercase())
        && is_sure(name)
        && named_secret(name) == Named::Secret
        && !name_words(name).iter().any(|w| no_value.contains(&w.as_str()))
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
    let rest = s[end..].trim_start_matches('\\');
    end + if rest.len() < s.len() - end && rest.starts_with('n') { s.len() - end - rest.len() + 1 } else { 0 }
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
        let address = text.starts_with("https://") || text.starts_with("http://");
        if !text.is_empty() && !(named == Named::Key && (address || is_algorithm_text(text) && !is_plain_text(text))) {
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
///
/// Where a text can be read in two ways, both are masked: a rule that decides
/// for one of them shows what the other would hide.
fn named_values(s: &str, spans: &mut Vec<Range<usize>>) {
    if named_values_as(s, Reading::Whole, spans) {
        named_values_as(s, Reading::Parts, spans);
    }
}

/// How [`named_values_as`] reads what can be two things.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reading {
    /// `password: a=b` is the value `b` with the type `a`, `password=a f("b")` is
    /// the call `a f` with the value `b`, and `SECRETS={"password": "x"}` in a
    /// literal is one value.
    Whole,
    /// `password: a=b` is the value `a=b`, `password=a f("b")` is the value `a`,
    /// and the names in a value have values of their own.
    Parts,
}

/// [`named_values`] in one reading. Returns whether the text can be read in the
/// other way too: when it is `false`, that one finds the same.
fn named_values_as(s: &str, reading: Reading, spans: &mut Vec<Range<usize>>) -> bool {
    let mut two = false;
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
        // In `escaped_quotes` a space stands before the quote.
        let mut at = if matches!(b.get(skip_spaces(b, i)), Some(b'"' | b'\'')) { skip_spaces(b, i) } else { i };
        while matches!(b.get(at), Some(b'"' | b'\'' | b'`' | b']')) {
            at += 1;
        }
        let after_name = at;
        // A type between the name and `=`: `char key[] =`, `var key string =`.
        let of_type =
            |eq: usize| matches!(b[at], b' ' | b'[') && !b[at..eq].contains(&b':') && b[at..eq].iter().any(|c| !matches!(c, b' ' | b'?'));
        if let Some(eq) = after_type(b, at).filter(|&eq| of_type(eq)) {
            at = eq;
        }
        at = skip_spaces(b, at);
        // `password += "x"`, `PASSWORD ?= x`, `password ||= "x"`.
        let compound =
            ["+", "||", "??", "?", "."].into_iter().find(|c| b[at..].starts_with(c.as_bytes()) && b.get(at + c.len()) == Some(&b'='));
        let spaced = at > after_name;
        at += compound.map_or(0, str::len);
        let op = b[at..].iter().take_while(|&&c| matches!(c, b'=' | b':' | b'>' | b'!' | b'~')).count();
        if op == 0 || op > 3 || !b[at..at + op].iter().any(|c| matches!(c, b'=' | b':')) || b[at..].starts_with(b"://") {
            continue;
        }
        // Not `Secret::new(`.
        if &b[at..at + op] == b"::" {
            continue;
        }
        // `login(withPassword: "x")`, `[x initWithPassword:@"x"]`.
        let literal = || {
            let value = skip_spaces(b, at + op);
            matches!(b[value..], [b'"' | b'\'', ..] | [b'@', b'"', ..])
        };
        let label = ["with", "With", "initWith"].iter().any(|w| name.starts_with(w)) && literal();
        let named = if label { named_call(name) } else { named_secret(name) };
        if named == Named::No {
            continue;
        }
        // `KEY=x`, and `KEY := x` or `KEY ?= x` of a makefile.
        // In lower case it is code: `token := md5.New()`, `key += md5(x)`.
        let make = || (compound.is_some() || &b[at..at + op] == b":=") && !s[start..after_name].contains(|c: char| c.is_ascii_lowercase());
        let env = (!spaced && b[at] == b'=' && compound.is_none()) || make();
        let mut colon = &b[at..at + op] == b":";
        at += op;
        let op_end = at;
        // `key: &str = "..."`, `key: string = "..."`. A name with a hyphen has
        // no type: `key token-signing: kty = "EC"`.
        // The `=` at the end of `password: dGlnZXI=` is one of base64.
        let padding = |eq: usize| {
            let rest = b[eq + 1..].strip_prefix(b"\"").or(b[eq + 1..].strip_prefix(b"'")).unwrap_or(&b[eq + 1..]);
            let blank = rest.iter().take(64).take_while(|c| c.is_ascii_whitespace()).count();
            // `password: str= "x"` has a type.
            !b[eq - 1].is_ascii_whitespace() && (blank > 0 || rest.is_empty()) && !matches!(rest.get(blank), Some(b'"' | b'\''))
        };
        let typed = (b[at - 1] == b':' && !name.contains('-')).then_some(at).and_then(|t| after_type(b, t));
        if let Some(eq) = typed {
            let whole = !padding(eq);
            // `key: str= x` has a type too.
            let parts = (whole || starts_with_type(&s[at..eq])) && is_type_before(s, start, at, eq, named);
            two |= whole != parts;
            let is_type = if reading == Reading::Whole { whole } else { parts };
            if is_type {
                at = eq + 1;
                colon = false;
            }
        }
        at = skip_spaces(b, at);
        // `'?token=' + 'x'`: the quotation mark after the operator closes the
        // literal that the name is in, and the value is in the next one.
        let mut joint = false;
        if !spaced && after_name == i && at == op_end && matches!(b.get(at), Some(b'"' | b'\'')) && in_literal(s, start, b[at]) {
            let next = skip_spaces(b, at + 1);
            let joined = matches!(b.get(next), Some(b'+' | b'.' | b'&' | b',')).then(|| skip_spaces(b, next + 1));
            if let Some(next) = joined {
                (at, joint) = (next, true);
            }
        }
        // Around a literal: `[]byte("x")`, `new SecretKeySpec("x"`, `Some("x")`.
        let mut value = at;
        let mut looks_up = false;
        // What a call that does more than convert takes is not the value.
        let mut computes = false;
        for _ in 0..3 {
            if literal_at(b, value).is_some() {
                break;
            }
            let call = value
                + b[value..].iter().take(64).take_while(|&&c| ident(c) || matches!(c, b'.' | b':' | b'[' | b']' | b'&' | b' ')).count();
            if b.get(call) != Some(&b'(') {
                break;
            }
            let own = s[value..call].trim_end();
            // `password=tigerlily login("bob")`: the word before is the value, and
            // `password => hexdigest String("x")` has it in the call.
            let words = own.trim_end_matches([' ', ':', '&', '[', ']']);
            if words.rsplit_once(' ').is_some_and(|(before, call)| !call.starts_with([':', '.']) && !is_before_call(before)) {
                two = true;
                if reading == Reading::Parts {
                    break;
                }
            }
            let of = last_name(own).to_ascii_lowercase();
            // `os.environ.get("KEY")`, `ENV.fetch("KEY")`, `env::var("KEY")`.
            let of_env = LOOKUP_CALLS.contains(&of.as_str()) && own.to_ascii_lowercase().contains("env");
            looks_up = of_env || ["getenv", "lookupenv", "getproperty", "getstring"].contains(&of.as_str());
            computes = SELECTING_CALLS.iter().any(|c| own.to_ascii_lowercase().ends_with(c)) || !CONVERSIONS.contains(&of.as_str());
            value = skip_spaces(b, call + 1);
        }
        if let Some(open) = literal_at(b, value) {
            // `getenv("NAME", "default")`: `code_literals` tells them apart.
            if looks_up {
                i = open;
                continue;
            }
            // `String password = MessageDigest.getInstance("MD5")...`: that is
            // the algorithm and not the password.
            let text = &s[(open + 1).min(s.len())..literal_end(b, open)];
            if computes && is_algorithm_text(text) && !is_plain_text(text) {
                i = open;
                continue;
            }
            // A dot after `name` or a `key` word: `k = "aes"` stays.
            let named = if says_hash(name) { Named::Key } else { named };
            i = mask_literals(s, open, named, spans).max(i);
            continue;
        }
        // `'?token=' + x`: a name.
        if joint {
            continue;
        }
        // `UID=sa;PWD={x};`: the quotes of a connection string.
        if named == Named::Secret && !colon && after_name == i && b.get(at) == Some(&b'{') {
            let end = braced_end(b, at);
            let after = s[..start].trim_end_matches(' ').ends_with(';');
            // `PWD = {x}` with spaces is one in a literal only.
            let text = || after && (in_literal(s, start, b'"') || in_literal(s, start, b'\''));
            let of_list = |e: usize| if spaced || at > op_end { text() } else { after || b.get(e + 1) == Some(&b';') };
            // `PWD={password}` is a template.
            if let Some(end) = end.filter(|e| of_list(*e) && !is_expression(&s[at + 1..*e])) {
                spans.push(at + 1..end);
                i = end;
                continue;
            }
        }
        let upper = name.len() > 1 && !name.bytes().any(|c| c.is_ascii_lowercase());
        // Any key in an environment file; one in YAML when its name says what
        // it is for (`encryption_key: ...`).
        let words = if named == Named::Key { name_words(name).len() } else { 2 };
        if named == Named::Key && !(env && upper) && !(colon && words > 1) {
            continue;
        }
        // In a literal of its own, which `escaped_quotes` is for.
        if b.get(at) == Some(&b'\\') {
            continue;
        }
        let variable = name.len() > 1 && !name.bytes().any(|c| c.is_ascii_lowercase());
        let of_shell = (name.starts_with("--") || variable) && !spaced && at == op_end && !colon;
        let mut long = false;
        // An unquoted value, as in an environment file or YAML. Code has
        // expressions there: those keep their names.
        if value_end <= at {
            let stop = |c: char| c.is_whitespace() || c.is_control() || matches!(c, ',' | ';' | ')' | '}' | '"' | '\'' | '<');
            value_end = at + s[at..].find(stop).unwrap_or(s.len() - at);
            // `--password=a'b'`, `--password=a,b`: a shell reads on.
            if of_shell && value_end > at && (b[at] == b'{' || matches!(b.get(value_end), Some(b'"' | b'\'' | b','))) {
                let word = shell_word(s, at, false).filter(|w| {
                    w.end > value_end
                        && (b[at] == b'{' || b[value_end] == b',' || b[w.end - 1] == b[value_end])
                        && !s[value_end.min(w.end)..w.end].contains(['=', '(', '[', '{', '$', '`'])
                });
                long = word.is_some();
                value_end = word.map_or(value_end, |word| word.end);
            }
        }
        let mut end = value_end;
        // What the tests below read of a value: a name can stand in a value of
        // any length, and so can a thousand of them.
        let seen = boundary(s, end.min(at + MAX_READ));
        if env && upper && of_environment(&s[..start]) {
            // Only white space ends it, and it is no code.
            let len = b[at..].iter().take(MAX_READ).take_while(|c| !c.is_ascii_whitespace() && **c != b'"').count();
            end = boundary(s, at + len);
            // `KEY_BYTES=32` is a size.
            let digits = b[at..].iter().take(5).take_while(|c| c.is_ascii_digit()).count();
            let size = name.ends_with("BYTES") && (1..5).contains(&digits) && !b.get(at + digits).is_some_and(u8::is_ascii_alphanumeric);
            if end > at && !size && !is_reference(&s[at..end]) {
                spans.push(at..end);
                i = end;
                value_end = end;
            }
            continue;
        }
        let schemes = ["basic", "bearer", "digest", "token", "key", "apikey", "negotiate", "ntlm", "jwt"];
        if name.to_ascii_lowercase().ends_with("authorization") && schemes.contains(&s[at..seen].to_ascii_lowercase().as_str()) {
            // `Authorization: Token x`: the scheme, and the rest of the line.
            let line = b[at..].iter().take(MAX_READ).take_while(|c| !matches!(c, b'\n' | b'\r' | b'"' | b'\'' | b'`' | b',')).count();
            let rest = skip_spaces(b, end);
            if s[rest..boundary(s, at + line)].contains(char::is_alphanumeric) && !is_reference(&s[rest..boundary(s, at + line)]) {
                i = boundary(s, at + line);
                spans.push(rest..i);
                value_end = i;
                continue;
            }
        }
        let line_end = boundary(s, line_value(b, at));
        if named == Named::Secret && at_line_start(&b[..start]) && is_phrase(&s[at..line_end]) {
            spans.push(at..line_end);
            i = line_end;
            value_end = line_end;
            continue;
        }
        let text = &s[at..seen];
        let rest = &s[end..boundary(s, s.len().min(end + MAX_READ))];
        let alone = rest.trim_start_matches([' ', '\t']).starts_with(['\r', '\n', '#']) || rest.trim_start().is_empty();
        // `@name`, `*name` and `$name` are no values, `@dmin123xyz` is one.
        let sigil = text.starts_with(['$', '&', '*', '@']);
        let plain = |t: &str| t.bytes().all(|c| c.is_ascii_alphabetic() || matches!(c, b'_' | b'.' | b'-'));
        let expression = text.contains(['(', '[', '{'])
            || text.starts_with('.')
            || text.contains("::")
            || (sigil && !(colon && alone && !plain(&text[1..])));
        // `--password=@x`, `PASSWORD={x}y`: a shell has none there.
        let expression = expression
            && !(of_shell && named == Named::Secret && text.starts_with(['@', '{']) && !is_placeholder(text) && !text.contains(['(', '[']));
        let word = text.bytes().all(|c| c.is_ascii_alphabetic() || matches!(c, b'_' | b'.'));
        // `{password: tigerlily, cipher: des}`, `# password: tigerlily, new`.
        let listed = matches!(b.get(end), Some(b',' | b'}'));
        let odd = colon
            && listed
            && text.len() >= 6
            && text.bytes().all(|c| c.is_ascii_lowercase())
            && !CODE_WORDS.contains(text)
            && !is_type_word(text);
        let snake = colon && text.contains('_') && !text.contains('.') && !text.ends_with("_t") && named_secret(text) == Named::No;
        let shown = word && !odd && !(env || alone && (snake || !is_type_word(text)));
        // Of a key, a name stays: that is a type or a variable.
        let name_of_key =
            named == Named::Key && !upper && (word || !alone || is_identifier(text) && text.starts_with(|c: char| c.is_ascii_uppercase()));
        if text.is_empty() || expression || shown || name_of_key || (is_algorithm_text(text) && !is_plain_text(text)) {
            continue;
        }
        spans.push(at..end);
        // `SECRETS={"password": "x"}` in a literal: the word of a shell ends at
        // the blank, and the names in it have values of their own. So has the
        // one in `secret: password: x`.
        let inside = long || text.ends_with(':');
        two |= inside;
        i = if inside && reading == Reading::Parts { at } else { end };
    }
    two
}

/// Whether the text from `at` to the `=` at `eq` is the type of the name at
/// `name`: `password: str = x`, `token: Token="x"`. In `password: Sommer2024=x9`
/// and `password: dGlnZXI=, new` it is the value.
fn is_type_before(s: &str, name: usize, at: usize, eq: usize, named: Named) -> bool {
    let b = s.as_bytes();
    if b[eq - 1].is_ascii_whitespace() {
        return true;
    }
    if starts_with_type(&s[at..eq]) {
        return true;
    }
    let value = skip_spaces(b, eq + 1);
    // Unless it closes the literal that the name is in.
    if let Some(open) = literal_at(b, value) {
        return !in_literal(s, name, b[open]);
    }
    let len = b[value..]
        .iter()
        .take(64)
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b':' | b'[' | b']' | b'&'))
        .count();
    // `host_key: type=rsa`.
    b.get(value + len) == Some(&b'(') || (named == Named::Key && is_algorithm_text(&s[value..value + len]))
}

/// Whether `own` starts with the name of a common type: `str`, `&'static str`.
fn starts_with_type(own: &str) -> bool {
    let own = own.trim_start().trim_start_matches(['&', '*']);
    let own = own.strip_prefix("'static ").unwrap_or(own);
    let word = &own[..own.find(|c: char| !c.is_ascii_alphanumeric()).unwrap_or(own.len())];
    !own[word.len()..].starts_with(['.', '_']) && (is_type_word(word) || ["bool", "boolean", "int", "float"].contains(&word))
}

/// Whether a call can follow the last word of `before`: `new f(`, `x or f(`.
fn is_before_call(before: &str) -> bool {
    const WORDS: [&str; 20] = [
        "new", "await", "try", "mut", "unsafe", "return", "yield", "ref", "const", "static", "not", "do", "or", "and", "if", "else",
        "unless", "then", "in", "is",
    ];
    let word = before.trim_end().rsplit(' ').next().unwrap_or_default();
    WORDS.contains(&word.trim_start_matches([':', '[', '&'])) || word.ends_with(['.', ':', '&', '[', ']'])
}

/// Where the value in braces that open at `at` ends: `}}` stands for a brace in it.
fn braced_end(b: &[u8], at: usize) -> Option<usize> {
    let limit = b.len().min(at + 256);
    let mut i = at + 1;
    while i < limit && b[i] != b'\n' {
        match (b[i], b.get(i + 1)) {
            (b'}', Some(b'}')) => i += 2,
            (b'}', _) => return (i > at + 1).then_some(i),
            _ => i += 1,
        }
    }
    None
}

/// Whether `text` in the braces of a template is code: `password`,
/// `cfg.pin`, `f(x)`, `row["pin"]`.
fn is_expression(text: &str) -> bool {
    let name = text.bytes().take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.')).count();
    let (name, rest) = text.split_at(name);
    let path = name.contains('.') && !name.split('.').any(|w| w.is_empty() || w.starts_with(|c: char| c.is_ascii_digit()));
    let called = !name.is_empty() && (rest.starts_with('(') && rest.ends_with(')') || rest.starts_with('[') && rest.ends_with(']'));
    named_secret(text) != Named::No || (path && rest.is_empty()) || called
}

/// Whether the word `value` of a command is a variable or what a template fills
/// in: `$PASS`, `%PASS%`, `%s`, `{password}`, `<key>`. Brackets are around the whole.
fn is_placeholder(value: &str) -> bool {
    let whole = |open: char, close: char| value.starts_with(open) && value.find(close) == Some(value.len() - 1);
    let format = value.starts_with('%') && (value.len() <= 2 || value.ends_with('%'));
    format || is_template(value) || whole('{', '}') || whole('<', '>') || value.starts_with(['$', '`']) && is_reference(value)
}

/// Whether the place `at` is in a literal between the quotation marks `quote`,
/// as far as the line before it tells.
fn in_literal(s: &str, at: usize, quote: u8) -> bool {
    let before = s.as_bytes()[..at].iter().rev().take(512).take_while(|c| **c != b'\n');
    before.filter(|c| **c == quote).count() % 2 == 1
}

/// Whether `before`, the text before a name in capitals and `=`, makes it one
/// of an environment: the start of a line, `export`, `ENV`, `-e`.
fn of_environment(before: &str) -> bool {
    let line = &before[clip_at(before, before.len(), 128)..];
    let line = line.rsplit('\n').next().unwrap_or_default().trim();
    line.is_empty() || line == "-" || ["export", "ENV", "ARG", "set", "env", "-e", "--env", "--build-arg"].iter().any(|w| line.ends_with(w))
}

/// Whether `value` refers to another one: `$NAME`, `${name}`, `$(command)`,
/// `%NAME%`, a call.
fn is_reference(value: &str) -> bool {
    let name = |t: &str| t.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') && !t.is_empty();
    let shell = value.strip_prefix('$').is_some_and(|t| {
        t.starts_with(['{', '(']) || (name(t) && (!t.bytes().any(|c| c.is_ascii_lowercase()) || !t.bytes().any(|c| c.is_ascii_digit())))
    });
    let call = value
        .split_once('(')
        .is_some_and(|(f, rest)| rest.contains(')') && f.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b':')));
    // `{token}` and `{a}:{b}`, but not `{tiger}lily`.
    let braces = value.starts_with('{') && (is_template(value) || value.find('}').is_none_or(|i| i + 1 == value.len()));
    shell || call || braces || value.starts_with(['`', '<']) || (value.len() > 2 && value.starts_with('%') && value.ends_with('%'))
}

fn at_line_start(before: &[u8]) -> bool {
    let lead = before.iter().rev().take(64).take_while(|c| matches!(c, b' ' | b'\t' | b'-' | b'#' | b'/' | b'*')).count();
    lead == before.len() || before[before.len() - lead - 1] == b'\n'
}

/// The end of an unquoted value at `at` that goes to the end of its line, or
/// to a comment.
fn line_value(b: &[u8], at: usize) -> usize {
    let len = b[at..].iter().take(256).take_while(|c| !matches!(c, b'\n' | b'\r')).count();
    let line = &b[at..at + len];
    let end = line.windows(2).position(|w| w[0].is_ascii_whitespace() && matches!(w[1], b'#' | b';')).unwrap_or(len);
    at + line[..end].trim_ascii_end().len()
}

/// Two words or more and nothing of code: a passphrase.
fn is_phrase(value: &str) -> bool {
    let code = [
        "if", "else", "or", "and", "not", "await", "new", "return", "for", "in", "is", "lambda", "as", "then", "str", "string", "none",
        "null", "must", "from", "to",
    ];
    value.len() < 200
        && value.split(' ').count() > 1
        && value.chars().all(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_' | '!' | '.' | '\''))
        && !value.split(' ').any(|w| w.is_empty() || code.contains(&w.to_ascii_lowercase().as_str()))
        && !is_algorithm_text(value)
}

/// Rule 3 where no operator stands between the name and its value: options
/// of a command (`--password x`, `-pass pass:x`, `curl -u user:x`), XML
/// (`<password>x</password>`), a statement of SQL (`IDENTIFIED BY 'x'`), a
/// header of a server's settings (`proxy_set_header X-Api-Key x`), and a
/// sentence (`password is hunter2`).
///
/// `inner`: no quotation mark in `s` is that of a language around a command
/// ([`without_quotes`]).
fn command_values(s: &str, inner: bool, spans: &mut Vec<Range<usize>>) {
    let b = s.as_bytes();
    let word_end = |at: usize| {
        // `tiger\ lily` is one word of a shell.
        let space = |k: usize, c: u8| c.is_ascii_whitespace() && !(c == b' ' && k > 0 && b[at + k - 1] == b'\\');
        let stop = |(k, c): (usize, &u8)| space(k, *c) || matches!(c, b'"' | b'\'' | b'`' | b',' | b';' | b')' | b'<' | b'|');
        boundary(s, at + b[at..].iter().take(1024).enumerate().position(stop).unwrap_or((b.len() - at).min(1024)))
    };
    let name_byte = |c: &u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.' | b':');
    let commands = Commands::of(s, inner);
    let mysql = commands.mysql;
    // The command that an option at `at` is of, and not a path: `/lib/mysql`,
    // but `/usr/bin/mysql`. Also `$MYSQL` and `$(MYSQL)`.
    // `Some(true)` after `openssl`, whose options have one hyphen and long names.
    let of_mysql = |at: usize, names: [&str; 2]| {
        let words = s[clip_at(s, at, 256)..at].split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '`' | ','));
        let is_one = |w: &str| {
            // `X=$(mysql ...)`, `cd /tmp;mysql ...`.
            if w.split(['|', ';', '&', '(']).skip(1).any(|own| names.iter().any(|n| own.starts_with(n))) {
                return true;
            }
            // `@mysql` of a makefile, `%x(mysql ...)` of Ruby.
            let own = w.rsplit_once("bin/").or_else(|| w.rsplit_once("bin\\")).map_or(w, |(_, own)| own);
            let own = own.trim_start_matches('@').trim_start_matches("./");
            let own = own.rsplit_once('(').filter(|(call, _)| !call.ends_with('$')).map_or(own, |(_, own)| own);
            let variable = own.strip_prefix('$').map(|v| v.trim_start_matches(['{', '(']).to_ascii_lowercase());
            names.iter().any(|n| own.starts_with(n) || variable.as_ref().is_some_and(|v| v.starts_with(n)))
        };
        // Where one command ends and which is the last is not known for sure
        // (`mysql -e "a; b" -px`, `mysql x; sudo $DB -px`), so all of them count.
        let (mut found, mut ended, mut openssl) = (false, false, false);
        for w in words {
            let one = is_one(w);
            openssl = !one && (openssl || ended && w.starts_with("openssl"));
            found |= one;
            ended = w.ends_with([';', '|', '&']);
        }
        found.then_some(openssl)
    };
    let mut i = 0;
    while i < b.len() {
        let start = i;
        let before = if i == 0 { b' ' } else { b[i - 1] };
        if b[i] == b'<' {
            let len = b[i + 1..].iter().take(128).take_while(|c| name_byte(c)).count();
            i += 1 + len;
            let own = s[start + 1..i].rsplit(':').next().unwrap_or_default();
            // `<property name="password">x</property>`, `<entry key="password">`.
            let attribute = ["name", "key"].iter().find_map(|w| {
                let rest = s[i..].strip_prefix(' ')?.trim_start_matches(' ').strip_prefix(w)?.strip_prefix("=\"")?;
                rest.as_bytes().iter().take(129).position(|c| *c == b'"').map(|n| &rest[..n])
            });
            let of_secret = attribute.map(|n| named_secret(last_name(n))).filter(|n| *n == Named::Secret);
            let named = of_secret.unwrap_or(named_region(own));
            if len == 0 || named == Named::No || !matches!(b.get(i), Some(b'>' | b' ')) {
                continue;
            }
            // The value goes up to the closing tag: `Vec<Secret> f()` has none.
            let Some(open) = b[i..].iter().take(256).position(|c| *c == b'>').map(|n| n + i + 1) else { continue };
            const CDATA: &str = "<![CDATA[";
            let open = if s[open..].starts_with(CDATA) { open + CDATA.len() } else { open };
            let end = open + b[open..].iter().take(MAX_READ).position(|c| *c == b'<').unwrap_or(0);
            if (b[end.min(b.len())..].starts_with(b"</"))
                && !(named == Named::Key && is_algorithm_text(&s[open..end]))
                && !s[open..end].trim().is_empty()
            {
                spans.push(open..end);
                i = end;
            }
            continue;
        }
        let of_word = before.is_ascii_whitespace() || matches!(before, b'"' | b'\'' | b'(' | b'[' | b'{' | b'`' | b'=');
        // `mysql -ptigerlily`: the only option whose value has no space before,
        // also after others in one word (`-NBpx`).
        if mysql && of_word && b[i] == b'-' {
            let flags = b[i + 1..].iter().take(16).take_while(|c| b"ABCEGHLNXbcfgijnqrstvwV".contains(c)).count();
            let at = i + flags + 2;
            let starts = |c: &u8| {
                b[at..].starts_with(b"$'")
                    || (c.is_ascii_graphic() || *c >= 0x80)
                        && !matches!(c, b'$' | b'`' | b')' | b';' | b',' | b'|' | b'\\' | b'<' | b'>' | b'-')
            };
            let of = (b.get(at - 1) == Some(&b'p') && b.get(at).is_some_and(starts)).then(|| of_mysql(i, ["mysql", "mariadb"])).flatten();
            if let Some(openssl) = of {
                let len = b[i..].iter().take(64).take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')).count();
                let option = &s[i..i + len];
                // `mysql x; tool -passphrase y`: the password `assphrase`, or an
                // option with one. Both are masked, but after `openssl`.
                let long = option.len() > 3 && named_secret(option.trim_start_matches('-')) != Named::No
                    || commands.any() && commands.value(s, i, word_end(i)).is_some();
                if !(long && openssl) {
                    let value = attached(s, i, at, inner);
                    const NAMES: [&str; 8] = ["port", "path", "print", "plugin", "prefix", "package", "profile", "protocol"];
                    let other = |v: &Range<usize>| NAMES.contains(&&s[at - 1..v.end]) || ["-cipher", "-ciphersuites"].contains(&option);
                    let end = value.as_ref().map_or(at, |v| v.end.max(at));
                    spans.extend(value.filter(|v| !other(v)));
                    if !long {
                        i = end;
                        continue;
                    }
                }
            }
        }
        // An option of one of the commands above.
        if b[i] == b'-' && of_word && commands.any() {
            if let Some(value) = commands.value(s, i, word_end(i)) {
                // The value of another option can stand in it: `-H "Cookie: a"`.
                i = value.end.max(i + 1);
                spans.push(value);
                continue;
            }
        }
        if b[i] == b'-' && of_word {
            let len = b[i..].iter().take(64).take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')).count();
            i += len.max(1);
            let option = &s[start..i];
            let at = next_word(b, i);
            let own = match b.get(at) {
                // `"--passphrase", "x"` and `.arg("-k").arg("x")`.
                Some(&q @ (b'"' | b'\'')) if at == i && q == before => next_argument(s, i + 1),
                Some(b'"' | b'\'') if at > i => quoted_value(s, at),
                None | Some(b'-' | b'"' | b'\'' | b'<' | b'=' | b':') => None,
                _ if at == i => None,
                Some(b'$') => secret_word(s, at, inner),
                _ => shell_word(s, at, inner),
            };
            let Some(Range { start: at, end }) = own else { continue };
            // A shell takes brackets in quotation marks as they are.
            let quoted = at > start + option.len() + 1 && matches!(b[at - 1], b'"' | b'\'');
            // `tigerlily\ strcmp(`, `tigerlily${f(x)}`: a word goes on, but a secret
            // has no brackets, which are of code.
            let first = |r: Range<usize>| s[r.clone()].find(['\\', '$', '"', '\'']).map_or(r.end, |n| r.start + n);
            let bracket = s[at..end].contains(['(', '[']);
            let end = if bracket && first(at..end) > at && !quoted { first(at..end) } else { end };
            let value = &s[at..end];
            let named = named_secret(option.trim_start_matches('-'));
            let shown = is_key_path(value)
                || (is_algorithm_text(value) && !is_plain_text(value))
                || (value.contains(['(', '[']) && !quoted)
                || value.starts_with(['.', '/', '~'])
                || (value.starts_with('$') && is_reference(value))
                // `[--password PASSWORD]` of a manual.
                || (before == b'[' && value.ends_with(']'));
            let text = value.contains(char::is_alphanumeric);
            // `--key FILE` of a manual.
            let blank =
                value.len() <= 8 && ["file", "path", "value", "name", "option", "needs"].contains(&value.to_ascii_lowercase().as_str());
            let shown = shown || blank;
            if named != Named::No && option.len() > 3 && text && !shown && !CODE_WORDS.contains(value) {
                spans.push(at..end);
            }
            continue;
        }
        if b[i].is_ascii_alphanumeric() {
            let len = b[i..].iter().take_while(|c| c.is_ascii_alphanumeric() || **c == b'_').count();
            i += len;
            let word = &s[start..i];
            // The password sources of `openssl` (openssl-passphrase-options).
            if word == "pass"
                && b.get(i) == Some(&b':')
                && of_word
                && b.get(i + 1).is_some_and(|c| !c.is_ascii_whitespace() && !matches!(c, b':' | b'*' | b'"' | b'\''))
            {
                // `-pass 'pass:two words'`.
                let end = if matches!(before, b'"' | b'\'') { closing(b, i + 1, before) } else { None };
                let end = end.or_else(|| shell_word(s, i + 1, inner).map(|word| word.end)).unwrap_or(i + 1);
                spans.push(i + 1..end);
                i = end;
                continue;
            }
            // `ENV DB_PASSWORD x`, `setenv DB_PASSWORD x`.
            if ["ENV", "setenv", "SetEnv", "setx"].contains(&word) && b.get(i) == Some(&b' ') && at_line_start(&b[..start]) {
                let name = skip_spaces(b, i);
                let end = name + b[name..].iter().take(129).take_while(|c| c.is_ascii_alphanumeric() || **c == b'_').count();
                let of_secret = b.get(end) == Some(&b' ') && is_sure(&s[name..end]) && named_secret(&s[name..end]) == Named::Secret;
                if let Some(value) =
                    of_secret.then_some(end).and_then(|end| secret_word(s, skip_spaces(b, end), inner)).filter(|v| b[v.start] != b'-')
                {
                    i = value.end;
                    spans.push(value);
                    continue;
                }
            }
            if word == "passwd" && commands.openssl {
                passwd_words(s, start, i, inner, spans);
            }
            // `ConvertTo-SecureString "x" -AsPlainText -Force` of PowerShell.
            if word.eq_ignore_ascii_case("securestring") && s[clip_at(s, start, 10)..start].eq_ignore_ascii_case("convertto-") {
                let near = &s[i..boundary(s, b.len().min(i + 64))];
                let open = i + near.find(['"', '\'']).unwrap_or(near.len());
                let options = s[i..open].split(' ').all(|w| w.is_empty() || w.starts_with('-') && !w.contains(['$', ';', '|', ')']));
                if let Some(value) = quoted_value(s, open).filter(|_| options) {
                    i = value.end;
                    spans.push(value);
                    continue;
                }
            }
            // `mysqladmin -u root password x`.
            if word == "password" && mysql && of_word && of_mysql(start, ["mysqladmin", "mariadb-admin"]).is_some() {
                let value = if !before.is_ascii_whitespace() && b.get(i) == Some(&before) {
                    next_argument(s, i + 1)
                } else {
                    secret_word(s, skip_spaces(b, i), inner)
                };
                if let Some(value) = value.filter(|v| v.start > i && !s[v.clone()].starts_with('-')) {
                    i = value.end;
                    spans.push(value);
                    continue;
                }
            }
            if let Some(value) = header_value(s, word, i).or_else(|| sql_password(s, start, i)) {
                i = value.end;
                spans.push(value);
                continue;
            }
            if len > 128 || b.get(i) != Some(&b' ') || named_secret(word) != Named::Secret {
                continue;
            }
            let mut at = i + 1;
            for link in ["is ", "was ", "of ", "to "] {
                at += if s[at..].starts_with(link) { link.len() } else { 0 };
            }
            let end = word_end(at);
            let name = |w: &str| is_algorithm_text(w) || w.bytes().all(|c| c.is_ascii_alphabetic());
            // The word, or the first part of `x1\ f(y)`.
            let whole = &s[at..end];
            for value in [whole, whole.split("\\ ").next().unwrap_or_default()] {
                let value = value.trim_end_matches(['.', ':']);
                let mixed = value.bytes().any(|c| c.is_ascii_digit()) && value.bytes().any(|c| c.is_ascii_alphabetic());
                if mixed
                    && value.len() >= 6
                    && !value.contains(['(', '[', '=', '/', '{', '@'])
                    && !value.split(|c: char| !c.is_ascii_alphanumeric()).filter(|w| !w.is_empty()).all(name)
                {
                    spans.push(at..at + value.len());
                    break;
                }
            }
            continue;
        }
        i += 1;
        while !s.is_char_boundary(i) {
            i += 1;
        }
    }
}

/// The commands with options that [`Commands::value`] knows, as far as a text
/// names them.
#[derive(Clone, Copy)]
struct Commands {
    openssl: bool,
    curl: bool,
    sshpass: bool,
    mysql: bool,
    /// As in [`command_values`].
    inner: bool,
}

/// What an option of one of the [`Commands`] takes.
#[derive(Clone, Copy)]
enum Takes {
    Secret,
    /// `user:password`.
    User,
    /// A header: `X-Api-Key: x`.
    Header,
    /// `key:x`, `hexkey:x`, `secret:x`.
    Parameter,
    /// `file.pem:password`.
    File,
    /// `name=x`, or a file.
    Cookie,
}

impl Commands {
    fn of(s: &str, inner: bool) -> Self {
        // A variable of a shell or a makefile often has the name in capitals.
        let variable = |i: usize| ["$", "$(", "${", "%", "env:"].iter().any(|sigil| s[..i].ends_with(sigil));
        let has = |small: &str, capitals: &str| s.contains(small) || s.match_indices(capitals).take(16).any(|(i, _)| variable(i));
        Commands {
            openssl: has("openssl", "OPENSSL"),
            curl: has("curl", "CURL"),
            sshpass: has("sshpass", "SSHPASS"),
            mysql: has("mysql", "MYSQL") || has("mariadb", "MARIADB"),
            inner,
        }
    }

    /// Whether a text names one with an option of [`Self::option`].
    fn any(self) -> bool {
        self.openssl || self.curl || self.sshpass
    }

    /// What the option that `word` starts with takes, and the length of the
    /// option: what follows it in the word is its value (`-ua:x`, `--user=a:x`),
    /// or else the next word is.
    fn option(self, word: &str) -> Option<(Takes, usize)> {
        let is = |o: &str| word.strip_prefix(o).is_some_and(|rest| rest.is_empty() || rest.starts_with('='));
        if self.curl {
            let long = [
                ("--user", Takes::User),
                ("--proxy-user", Takes::User),
                ("--header", Takes::Header),
                ("--proxy-header", Takes::Header),
                ("--oauth2-bearer", Takes::Secret),
                ("--cert", Takes::File),
                ("--proxy-cert", Takes::File),
                ("--cookie", Takes::Cookie),
            ];
            if let Some((o, takes)) = long.into_iter().find(|(o, _)| is(o)) {
                return Some((takes, o.len()));
            }
            // One letter after the other, up to the first that takes a value:
            // `-sSfu a:x`. These take none.
            let letters = word.strip_prefix('-').unwrap_or_default().trim_start_matches(|c| "#012346BGIJLMNORSVZafgijklnpqsv".contains(c));
            let takes = match letters.as_bytes().first() {
                Some(b'u' | b'U') => Some(Takes::User),
                Some(b'H') => Some(Takes::Header),
                Some(b'E') => Some(Takes::File),
                Some(b'b') => Some(Takes::Cookie),
                _ => None,
            };
            if let Some(takes) = takes {
                return Some((takes, word.len() - letters.len() + 1));
            }
        }
        if self.openssl {
            // `openssl` takes two hyphens for one.
            let more = usize::from(word.starts_with("--"));
            let word = &word[more..];
            let is = |o: &str| word.strip_prefix(o).is_some_and(|rest| rest.is_empty() || rest.starts_with('='));
            if let Some(o) = ["-k", "-K", "-hmac"].into_iter().find(|o| is(o)) {
                return Some((Takes::Secret, more + o.len()));
            }
            if let Some(o) = ["-macopt", "-kdfopt", "-pkeyopt"].into_iter().find(|o| is(o)) {
                return Some((Takes::Parameter, more + o.len()));
            }
            // `-ktigerlily`, but not `-keyout` and other options.
            let own = word.strip_prefix("-k").filter(|rest| more == 0 && !["ey", "df", "file"].iter().any(|o| rest.starts_with(o)));
            if own.is_some() {
                return Some((Takes::Secret, 2));
            }
        }
        (self.sshpass && word.starts_with("-p")).then_some((Takes::Secret, 2))
    }

    /// The secret that the option at `at` takes, whose word ends at `end`.
    fn value(self, s: &str, at: usize, end: usize) -> Option<Range<usize>> {
        let b = s.as_bytes();
        let word = &s[at..end];
        // An option of `sshpass` itself, and not of the command that it runs.
        let own = || {
            let before = &s[clip_at(s, at, 256)..at];
            before.rfind("sshpass").is_some_and(|n| {
                let mut words =
                    before[n + 7..].split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',')).filter(|w| !w.is_empty());
                words.all(|w| w.starts_with('-'))
            })
        };
        let (takes, len) = self.option(word).or_else(|| {
            // `sshpass -vp x`.
            let flags = word.len() - word.strip_prefix('-')?.trim_start_matches(['v', 'e', 'h', 'V']).len();
            (self.sshpass && flags > 1 && word[flags..].starts_with('p') && own()).then_some((Takes::Secret, flags + 1))
        })?;
        let after = at + len;
        let literal = at > 0 && matches!(b[at - 1], b'"' | b'\'') && b.get(after) == Some(&b[at - 1]);
        let mut attached_to = false;
        let whole = match b.get(after)? {
            // `"-k", "x"` and `.arg("-k").arg("x")`, and `'-k' 'x'` of a shell.
            _ if literal => match next_argument(s, after + 1) {
                Some(value) => value,
                None => shell_word(s, Some(skip_spaces(b, after + 1)).filter(|n| *n > after + 1)?, self.inner)?,
            },
            c if c.is_ascii_whitespace() => {
                // The value of a user can start with a colon: there is none.
                let next = next_word(b, after);
                let none = match b.get(next) {
                    Some(b'-' | b'=') => true,
                    Some(b':') => !matches!(takes, Takes::User),
                    _ => false,
                };
                (!none).then(|| shell_word(s, next, self.inner))??
            }
            c => {
                attached_to = true;
                let start = after + usize::from(*c == b'=');
                item_end(s, at).map(|end| start..end).or_else(|| shell_word(s, start, self.inner))?
            }
        };
        let text = &s[whole.clone()];
        match takes {
            // `sshpass -e ssh -p22`: a port.
            Takes::Secret if attached_to && word.starts_with("-p") && text.bytes().all(|c| c.is_ascii_digit()) && !own() => None,
            Takes::Secret if literal => Some(whole),
            Takes::Secret => word_secret(s, whole),
            Takes::Parameter => {
                let (name, value) = text.split_once(':')?;
                let secret = ["key", "secret", "pass"].iter().any(|w| name.ends_with(w));
                secret.then(|| unquote(s, whole.end - value.len()..whole.end)).flatten()
            }
            Takes::Header => {
                let value = unquote(s, whole)?;
                header_secret(&s[value.clone()]).map(|n| value.start + n..value.end)
            }
            Takes::File => {
                // `C:\a.pem:x`.
                let n = text.rfind(':').filter(|n| *n > 2)?;
                unquote(s, whole.start + n + 1..whole.end)
            }
            Takes::Cookie => {
                let n = text.find('=')?;
                unquote(s, whole.start + n + 1..whole.end).filter(|r| !is_placeholder(&s[r.clone()]))
            }
            Takes::User => user_password(s, whole),
        }
    }
}

/// The end of a literal that starts with the option at `at`, when it is an item
/// of a list: `["mysql", "-ptiger lily"]`. What is in it is one word.
fn item_end(s: &str, at: usize) -> Option<usize> {
    let b = s.as_bytes();
    let quote = *b.get(at.checked_sub(1)?).filter(|c| matches!(c, b'"' | b'\''))?;
    let before = b[..at - 1].iter().rev().take(64).find(|c| !c.is_ascii_whitespace())?;
    let end = closing(b, at, quote)?;
    let after = b[end + 1..].iter().take(64).find(|c| !c.is_ascii_whitespace())?;
    (matches!(before, b',' | b'[' | b'(' | b'{') && matches!(after, b',' | b']' | b')' | b'}')).then_some(end)
}

/// The secret at `value`, in one word with the option at `at`.
fn attached(s: &str, at: usize, value: usize, inner: bool) -> Option<Range<usize>> {
    match item_end(s, at) {
        Some(end) => Some(value..end),
        None => secret_word(s, value, inner),
    }
}

/// Where the next word of a command after `at` starts, also on the next line
/// after a backslash.
fn next_word(b: &[u8], at: usize) -> usize {
    let mut next = skip_spaces(b, at);
    for _ in 0..4 {
        let line = match b.get(next..).unwrap_or_default() {
            [b'\\', b'\n', ..] => 2,
            [b'\\', b'\r', b'\n', ..] => 3,
            _ => break,
        };
        next = skip_spaces(b, next + line);
    }
    next
}

/// The word of a command at `at` as a shell reads it, with the quotation marks
/// in it: `bob:x`, `'bob':x`, `a"b c"`, `$(id -u):x`. `None` where there is none,
/// and for what stands for a value in a manual or a format (`<key>`, `%s`).
fn shell_word(s: &str, at: usize, inner: bool) -> Option<Range<usize>> {
    let b = s.as_bytes();
    let limit = b.len().min(at + 1024);
    let mut i = at;
    while i < limit {
        match b[i] {
            // An escaped quotation mark is read in `inner_values`, and a value
            // on the next line in `command_before`.
            b'\\' if matches!(b[i..].iter().find(|c| **c != b'\\'), None | Some(b'"' | b'\'' | b'`' | b'\n' | b'\r')) => break,
            b'\\' => i += 2,
            b'"' | b'\'' => match quoted_part(s, i, inner) {
                Some(end) => i = end,
                None => break,
            },
            // `$(id -u)`, `${USER}`, `${{ secrets.USER }}`.
            b'$' if matches!(b.get(i + 1), Some(b'(' | b'{')) => {
                let (open, close) = if b[i + 1] == b'(' { (b'(', b')') } else { (b'{', b'}') };
                let mut depth = 0usize;
                let end = b[i + 1..].iter().take(128).take_while(|c| **c != b'\n').position(|c| {
                    depth = depth + usize::from(*c == open) - usize::from(*c == close);
                    depth == 0
                });
                i += end.map_or(1, |n| n + 2);
            }
            // A list needs a comma between two words, a shell does not.
            b',' if b.get(i + 1).is_none_or(|c| c.is_ascii_whitespace() || matches!(c, b'"' | b'\'' | b'`' | b')' | b']' | b'}')) => break,
            b';' | b')' | b'<' | b'|' | b'`' => break,
            c if c.is_ascii_whitespace() => break,
            _ => i += 1,
        }
    }
    let end = boundary(s, i.min(b.len()));
    (end > at && &s[at..end] != "%s").then_some(at..end)
}

/// The end of the part in quotation marks at `at` of the word of a command,
/// after the closing one.
fn quoted_part(s: &str, at: usize, inner: bool) -> Option<usize> {
    let b = s.as_bytes();
    if inner {
        // Every quotation mark is one of the command.
        return closing(b, at + 1, b[at]).map(|end| end + 1);
    }
    // `":x"`: a user without a name.
    let value = if b.get(at + 1) == Some(&b':') && b.get(at + 2).is_some_and(|c| c.is_ascii_graphic() && *c != b[at]) {
        at + 1..closing(b, at + 1, b[at])?
    } else {
        quoted_value(s, at)?
    };
    Some(value.end + usize::from(b.get(value.end) == Some(&b[at])))
}

/// `word` without a quotation mark at its start and one at its end.
fn unquote(s: &str, word: Range<usize>) -> Option<Range<usize>> {
    let text = &s[word.clone()];
    let start = word.start + usize::from(text.starts_with(['"', '\'']));
    let end = word.end - usize::from(text.ends_with(['"', '\'']) && word.end > start);
    (start < end).then_some(start..end)
}

/// The secret in a word that is one: not a variable, but the value that
/// `${KEY:-x}` has otherwise, and `$'x'`.
fn word_secret(s: &str, word: Range<usize>) -> Option<Range<usize>> {
    let text = &s[word.clone()];
    if let Some(rest) = text.strip_prefix('$') {
        if rest.starts_with(['"', '\'']) {
            return unquote(s, word.start + 1..word.end);
        }
        let name = |c: char| !(c.is_ascii_alphanumeric() || c == '_');
        let rest = rest.strip_prefix('{')?.strip_suffix('}')?;
        let default = rest[rest.find(name)?..].trim_start_matches(':').strip_prefix(['-', '='])?;
        return (!default.is_empty() && !default.starts_with('$')).then(|| word.end - 1 - default.len()..word.end - 1);
    }
    unquote(s, word).filter(|r| s[r.clone()].contains(char::is_alphanumeric) && &s[r.clone()] != "%s")
}

/// [`word_secret`] of the word at `at`.
fn secret_word(s: &str, at: usize, inner: bool) -> Option<Range<usize>> {
    word_secret(s, shell_word(s, at, inner)?)
}

/// The password in `user:password`, the word of an option of `curl`. The colon
/// comes first: the user can be a variable, or missing.
fn user_password(s: &str, word: Range<usize>) -> Option<Range<usize>> {
    let b = s.as_bytes();
    // Not the colon in `${USER:-bob}`.
    let (mut i, mut depth) = (word.start, 0usize);
    let colon = loop {
        let Some(c) = b[..word.end].get(i) else {
            // A bracket that nothing closes is a character of the user.
            break (depth > 0).then(|| s[word.clone()].find(':')).flatten()? + word.start;
        };
        match *c {
            b'{' | b'(' => depth += 1,
            b'}' | b')' => depth = depth.saturating_sub(1),
            b':' if depth == 0 => break i,
            _ => {}
        }
        i += 1;
    };
    let user = s[word.start..colon].trim_matches(['"', '\'']);
    let value = unquote(s, colon + 1..word.end)?;
    let password = &s[value.clone()];
    let number = |t: &str| !t.is_empty() && t.bytes().all(|c| c.is_ascii_digit());
    // `docker run -u 1000:1000`, and two variables.
    let variable = user.is_empty() || user.starts_with(['$', '%', '{']);
    let shown = number(user) && number(password) || variable && is_placeholder(password);
    (!shown).then_some(value)
}

/// Where the value of the header `text` starts, if its name is a secret one:
/// `X-Api-Key: x`, `Authorization: Bearer x`.
fn header_secret(text: &str) -> Option<usize> {
    let (name, value) = text.split_once(':')?;
    let auth = name.to_ascii_lowercase().contains("auth");
    if named_secret(name.trim()) == Named::No && !auth {
        return None;
    }
    let value = value.trim_start();
    // Only here a scheme stands before it: `Authorization: Bearer x`.
    let scheme = name.trim().to_ascii_lowercase().ends_with("authorization");
    let value = if scheme { value.split_once(' ').map_or(value, |(_, v)| v) } else { value };
    (!value.is_empty() && !value.starts_with('$') && !is_placeholder(value)).then_some(text.len() - value.len())
}

/// Whether the word at `at` comes right after `openssl`, in a list of words too.
fn of_openssl(s: &str, at: usize) -> bool {
    let mut words = s[clip_at(s, at, 64)..at].split(|c: char| !c.is_ascii_alphanumeric()).rev();
    words.find(|w| !matches!(*w, "" | "arg" | "args")).is_some_and(|w| w.eq_ignore_ascii_case("openssl"))
}

/// The passwords after `openssl passwd`, whose last word is `start..at`: what is
/// no option and no value of one.
fn passwd_words(s: &str, start: usize, at: usize, inner: bool, spans: &mut Vec<Range<usize>>) {
    let b = s.as_bytes();
    if !of_openssl(s, start) {
        return;
    }
    // `["openssl", "passwd", "-1", "x"]`, or one text.
    let list = start > 0 && matches!(b[start - 1], b'"' | b'\'') && b.get(at) == Some(&b[start - 1]);
    let (mut next, mut of_option) = (at, false);
    for _ in 0..16 {
        let word = if list {
            next_argument(s, next + 1)
        } else {
            next += b[next..].iter().take(64).take_while(|c| matches!(c, b' ' | b'\t' | b',')).count();
            // `\ ` is a blank that belongs to the word.
            let blank = b[next..].starts_with(b"\\ ");
            next += if blank { 2 } else { 0 };
            if matches!(b.get(next), Some(b'|' | b';' | b'&' | b'>' | b')' | b'\n' | b'\r' | b'#' | b'\\' | b'`' | b']')) {
                return;
            }
            shell_word(s, next, inner)
        };
        let Some(word) = word else { return };
        next = word.end;
        let text = &s[word.clone()];
        if text.starts_with('-') {
            of_option = ["-salt", "-in", "-rand", "-writerand", "-provider", "-provider-path", "-propquery"].contains(&text);
        } else if !std::mem::take(&mut of_option) && !text.starts_with("\"$") {
            spans.extend(if list { (!text.starts_with('$')).then_some(word) } else { word_secret(s, word) });
        }
        // The quotation mark after a word is that of the whole command.
        if !list && matches!(b.get(next), Some(b'"' | b'\'')) {
            return;
        }
    }
}

/// The next `quote` after `at`, in the same line and near it.
fn closing(b: &[u8], at: usize, quote: u8) -> Option<usize> {
    let near = b.get(at..)?.iter().take(1024).take_while(|c| **c != b'\n');
    near.enumerate().find(|(k, c)| **c == quote && (*k == 0 || b[at + k - 1] != b'\\')).map(|(k, _)| at + k)
}

/// The text of the quoted value at `at`. In `"--password " + x + " -v"` the
/// quotation mark ends a literal: what follows it is then no value.
fn quoted_value(s: &str, at: usize) -> Option<Range<usize>> {
    let b = s.as_bytes();
    let quote = *b.get(at).filter(|c| matches!(c, b'"' | b'\''))?;
    let goes_on =
        |c: &u8| c.is_ascii_whitespace() || matches!(c, b'+' | b',' | b')' | b';' | b'.' | b']' | b'}' | b'&' | b'|' | b':') || *c == quote;
    if b.get(at + 1).is_none_or(goes_on) {
        return None;
    }
    let end = closing(b, at + 1, quote).unwrap_or_else(|| {
        let word = b[at + 1..].iter().take(1024).take_while(|c| !c.is_ascii_whitespace()).count();
        boundary(s, at + 1 + word)
    });
    let text = &s[at + 1..end];
    (text.contains(char::is_alphanumeric) && text != "%s").then_some(at + 1..end)
}

/// The place after the white space and the comments at `at`, as far as they are
/// near: `"password", /* a */ "x"`.
fn skip_gap(b: &[u8], at: usize) -> usize {
    let mut i = at + b[at..].iter().take(64).take_while(|c| c.is_ascii_whitespace()).count();
    for _ in 0..4 {
        let near = &b[i..b.len().min(i + 256)];
        let end = match near {
            [b'/', b'*', rest @ ..] => rest.windows(2).position(|w| w == b"*/").map(|n| n + 4),
            [b'/', b'/', ..] | [b'#', b' ', ..] => near.iter().position(|c| *c == b'\n'),
            _ => None,
        };
        let Some(end) = end else { break };
        i += end;
        i += b[i..].iter().take(64).take_while(|c| c.is_ascii_whitespace()).count();
    }
    i
}

/// The text of the literal that is the next item of a list, or the argument of
/// the next call of a chain, after the literal that ends before `at`.
fn next_argument(s: &str, at: usize) -> Option<Range<usize>> {
    let b = s.as_bytes();
    let spaces = |at: usize| skip_gap(b, at);
    let mut next = spaces(at.min(b.len()));
    match b.get(next)? {
        b',' => next += 1,
        b')' => {
            next = spaces(next + 1);
            (b.get(next) == Some(&b'.')).then_some(())?;
            next += 1 + b[next + 1..].iter().take(16).take_while(|c| c.is_ascii_alphanumeric() || **c == b'_').count();
            (b.get(next) == Some(&b'(')).then_some(())?;
            next += 1;
        }
        _ => return None,
    }
    let open = literal_at(b, spaces(next))?;
    let end = closing(b, open + 1, b[open])?;
    (end > open + 1).then_some(open + 1..end)
}

/// The command that goes on at `at` from the lines before, and the option in a
/// literal right before `at`, whose value comes next: `openssl enc \` and then
/// `-k x`, or `.arg("--passphrase")` and then `.arg("x")`. Empty without them.
fn command_before(s: &str, at: usize) -> String {
    let head = &s[clip_at(s, at, 512)..at];
    let next = s[at..].chars().take(64).find(|c| !c.is_whitespace());
    // A line goes on after a backslash or in a list, and before a `.`.
    let (mut lines, mut dot) = (Vec::new(), next == Some('.'));
    // In a comment, the lines before are those of the comment.
    let inside = before_comment(s[at..].split('\n').next().unwrap_or_default()).is_empty();
    for line in head.split_inclusive('\n').rev() {
        let code = if inside { line } else { before_comment(line) };
        // A line that is only a comment ends nothing.
        if code.is_empty() {
            continue;
        }
        if line.ends_with('\n') && !dot && !code.trim_end().ends_with(LINE_GOES_ON) {
            break;
        }
        lines.push(code);
        dot = line.trim_start().starts_with('.');
    }
    lines.reverse();
    let run = lines.concat();
    let commands = ["openssl", "curl", "sshpass", "mysql", "mariadb"];
    let command = commands.into_iter().filter_map(|c| run.rfind(c).map(|i| (i, c))).max();
    // `openssl passwd` takes its words as passwords.
    let passwd = |i: usize| run[i..].find("passwd").is_some_and(|n| of_openssl(&run, i + n));
    let command = command.map_or("", |(i, c)| if c == "openssl" && passwd(i) { "openssl passwd" } else { c });
    let end = run.trim_end();
    let takes = |option: &str| {
        let short = Commands::of(command, false).option(option).is_some_and(|(_, len)| len == option.len());
        let secret = option.len() > 3 && named_secret(option.trim_start_matches('-')) != Named::No;
        option.starts_with('-') && (short || secret)
    };
    // `-k \`, and the value on the next line.
    let word = end.strip_suffix('\\').and_then(|t| t.split_whitespace().next_back()).filter(|w| takes(w));
    let literal = end.strip_suffix([',', ')']).and_then(|t| {
        let quote = t.chars().next_back().filter(|c| matches!(c, '"' | '\''))?;
        let open = t[..t.len() - 1].rfind(quote)?;
        takes(&t[open + 1..t.len() - 1]).then_some(&end[open..])
    });
    match (command, word, literal) {
        ("", None, None) => String::new(),
        (_, Some(word), _) => format!("{command} {word} "),
        (_, _, literal) => format!("{command} {}", literal.unwrap_or_default()),
    }
}

/// What a line ends with when its call or its command goes on in the next one.
const LINE_GOES_ON: [char; 5] = ['\\', ',', '(', '[', '{'];

/// `line` up to its comment, as far as [`command_before`] needs it: nothing of a
/// line that is only one, and the code before one where the line goes on.
fn before_comment(line: &str) -> &str {
    let text = line.trim();
    if text.starts_with('#') || text.starts_with("//") || text.starts_with("* ") || (text.starts_with("/*") && text.ends_with("*/")) {
        return "";
    }
    let ends = [" #", "\t#", " //", "\t//", " /*"].into_iter().flat_map(|mark| line.match_indices(mark));
    let end = ends.map(|(i, _)| i).filter(|i| line[..*i].trim_end().ends_with(LINE_GOES_ON)).min();
    &line[..end.unwrap_or(line.len())]
}

/// The value of a header with a secret name in the settings of a server, after
/// the directive `word`, which ends at `at`: `proxy_set_header X-Api-Key x;`.
fn header_value(s: &str, word: &str, at: usize) -> Option<Range<usize>> {
    let b = s.as_bytes();
    let sets = ["proxy_set_header", "grpc_set_header", "add_header", "fastcgi_param", "uwsgi_param", "scgi_param"];
    if !sets.contains(&word) || b.get(at) != Some(&b' ') {
        return None;
    }
    let start = skip_spaces(b, at);
    let end = start + b[start..].iter().take(128).take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')).count();
    let value = skip_spaces(b, end);
    let name = &s[start..end];
    if value == end || (named_secret(name) == Named::No && !name.to_ascii_lowercase().contains("auth")) {
        return None;
    }
    let value = value + usize::from(matches!(b.get(value), Some(b'"' | b'\'')));
    let len = b[value..].iter().take(1024).take_while(|c| !matches!(c, b';' | b'\n' | b'\r' | b'"' | b'\'')).count();
    let stop = boundary(s, value + len);
    (stop > value && !s[value..stop].contains('$')).then_some(value..stop)
}

/// The password in a statement of SQL: `PASSWORD 'x'`, `IDENTIFIED BY 'x'`,
/// `IDENTIFIED BY x`, `IDENTIFIED WITH plugin AS 'x'`, `SET PASSWORD FOR a = 'x'`.
/// The word is `start..at`.
fn sql_password(s: &str, start: usize, at: usize) -> Option<Range<usize>> {
    let b = s.as_bytes();
    let word = &s[start..at];
    let by = (word.eq_ignore_ascii_case("by") || word.eq_ignore_ascii_case("as"))
        && s[clip_at(s, start, 64)..start].to_ascii_lowercase().contains("identified ");
    let names = ["password", "passwd", "passphrase", "passcode", "pwd"];
    if at - start > 64 || !by && !names.iter().any(|n| word.eq_ignore_ascii_case(n)) {
        return None;
    }
    let mut next = skip_spaces(b, at);
    // A space before the bracket is one of a sentence, or of `Context`.
    if b.get(at) == Some(&b'(') {
        next = skip_spaces(b, at + 1);
    }
    if b.get(at) == Some(&b' ') && b[next..].get(..4).is_some_and(|w| w.eq_ignore_ascii_case(b"for ")) {
        let eq = b[next..].iter().take(160).take_while(|c| **c != b'\n').position(|c| *c == b'=')?;
        next = skip_spaces(b, next + eq + 1);
    }
    // Without quotation marks, as Oracle takes it. `identified by the server` is
    // a sentence.
    if by && next > at && b.get(next).is_some_and(u8::is_ascii_alphanumeric) {
        let before = s[clip_at(s, start, 128)..start].to_ascii_lowercase();
        let len = b[next..].iter().take(128).take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$' | b'#' | b'!')).count();
        let word = &s[next..next + len];
        let other = ["password", "values", "external", "externally", "globally"].iter().any(|w| word.eq_ignore_ascii_case(w));
        let of_user = ["create user ", "alter user ", "create role ", "alter role "].iter().any(|w| before.contains(w))
            || ["GRANT ", "CONNECT TO "].iter().any(|w| s[clip_at(s, start, 128)..start].contains(w));
        return (of_user && !other).then_some(next..next + len);
    }
    let mut value = (next > at).then(|| quoted_value(s, next))??;
    // `'tiger''lily'`: two quotation marks stand for one.
    let quote = b[value.start - 1];
    while b.get(value.end) == Some(&quote) && b.get(value.end + 1) == Some(&quote) {
        let Some(end) = closing(b, value.end + 2, quote) else { break };
        value.end = end;
    }
    let text = &s[value.clone()];
    (by || !is_algorithm_text(text) || is_plain_text(text)).then_some(value)
}

/// The position of the `=` that a type at `at` ends with, if there is one.
fn after_type(b: &[u8], at: usize) -> Option<usize> {
    let of_type = |c: u8| {
        c.is_ascii_alphanumeric() || matches!(c, b'_' | b'[' | b']' | b' ' | b'&' | b'*' | b'<' | b'>' | b'?' | b'.' | b':' | b'|' | b'\'')
    };
    // In the brackets of a type after a colon there is more: `: [u8; 10]`,
    // `: Annotated[str, Field(min=1)]`. In `d[len(x)]` they are an index.
    let after_colon = b.get(at) == Some(&b':') || b[..at.min(b.len())].ends_with(b":");
    let in_brackets = |c: u8| of_type(c) || matches!(c, b',' | b';' | b'(' | b')');
    let (mut eq, mut depth) = (at, 0usize);
    while let Some(&c) = b.get(eq).filter(|_| eq - at < if depth > 0 { 192 } else { 48 }) {
        // A table of tuples is no secret: `TOKEN_KINDS: &[(&str, u8)] = `.
        let tuple = c == b'(' && !b[eq - usize::from(eq > at)].is_ascii_alphanumeric();
        let argument = c == b'=' && eq > at && b[eq - 1].is_ascii_alphanumeric();
        if !(of_type(c) || depth > 0 && after_colon && (in_brackets(c) || argument) && !tuple) {
            break;
        }
        match c {
            b'[' => depth += 1,
            b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
        eq += 1;
    }
    // `pass >= 1` is a comparison.
    let compares = matches!(b[at..eq].trim_ascii_start().first(), Some(b'<' | b'>'));
    (eq > at && !compares && b.get(eq) == Some(&b'=') && !matches!(b.get(eq + 1), Some(b'=' | b'>')) && !b[at..eq].ends_with(b":"))
        .then_some(eq)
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

/// How a call treats the literals in its arguments.
#[derive(Clone, Copy, Default)]
struct Callee {
    /// What its literals are.
    mark: Named,
    /// Its first argument names an algorithm (`Cipher.getInstance("...")`).
    selects: bool,
    /// Its first argument is the name of a setting (`getenv("X", "...")`).
    looks_up: bool,
    /// It compares its arguments (`strcmp(password, "...")`).
    compares: bool,
    /// It is a macro for tests and patterns (`assert_eq!`, `matches!`): only its
    /// first two arguments count, and only beside a name that [`is_sure`], since
    /// `assert_eq!(tokens.to_string(), "...")` is what parsers have.
    asserts: bool,
    /// It writes the others into the first one (`snprintf(password, n, "...")`).
    writes: bool,
    /// It takes a text for a person.
    message: bool,
    /// Each of its literals is a name (`EVP_PKEY_CTX_set_group_name`).
    names: bool,
    /// Its literals are what `mark` says after the first argument only
    /// (`sign(payload, "...")`).
    later: Named,
    /// It makes or reads a token: a literal beside `HS256` is its secret.
    token: bool,
    /// Its password is the argument after this many, if not 0 (`PASSWORD_AT`).
    password_at: usize,
}

/// Parts of the names of calls that take a key or a password as a literal.
const KEYED_CALLS: &[&str] = &[
    "hmac",
    "cmac",
    "gmac",
    "kmac",
    "poly1305",
    "siphash",
    "jwt",
    "jsonwebtoken",
    "cipher",
    "encrypt",
    "decrypt",
    "mcrypt",
    "pkey",
    "privatekey",
    "private_key",
    "private_bytes",
    "secretkey",
    "securitykey",
    "encodingkey",
    "decodingkey",
    "encryptionkey",
    "signingkey",
    "from_secret",
    "fernet",
    "pbkdf",
    "scrypt",
    "hkdf",
    "argon",
    "bcrypt",
    "pwhash",
    "hashpw",
    "bytestokey",
    "derivebytes",
    "derivekey",
    "derive_key",
    "keyivgen",
    "signwith",
    "signedstring",
    "importkey",
    "import_key",
    "keyspec",
    "keystore",
    "pkcs12",
    "x509certificate2",
    "loadkey",
    "setkey",
    "set_key",
    "blowfish",
    "twofish",
    "tripledes",
    "chacha",
    "salsa20",
    "camellia",
    "aria128",
    "aria256",
    "cast5",
    "cast6",
    "idea::new",
    "sm4",
    "arcfour",
    "arc4",
    "rc4",
    "rc2",
    "hs256",
    "hs384",
    "hs512",
    "secretbox",
    "secretstream",
    "aead",
    "unseal",
    "safeserializer",
    "timedserializer",
    "cookieparser",
];
/// Whole words that say the same, too short to look for inside others
/// (`describe` holds `des`).
const KEYED_WORDS: &[&str] = &["aes", "des", "tdes", "desede", "crypt", "jws", "jwe"];
/// Ciphers whose names are other words when they are not in capitals.
const KEYED_CAPITALS: &[&str] = &["IDEA", "CAST", "SEED", "ARIA", "MAC", "SM4"];
/// Methods that go on with the key material of the object they are called on
/// (`KeyStore.getInstance("JKS").load(in, "...")`). Not `update`: that is the
/// message.
const KEYED_METHODS: &[&str] = &["init", "load", "store", "getkey", "setkeyentry", "setentry", "getentry"];
/// Calls whose first argument names an algorithm. Not `pbkdf2_hmac`: in Rust
/// it is the password, in Python the hash, of which the known names stay.
const SELECTING_CALLS: &[&str] = &[
    "getinstance",
    "createcipheriv",
    "createdecipheriv",
    "createcipher",
    "createdecipher",
    "createhmac",
    "createhash",
    "hash_hmac",
    "hash_pbkdf2",
    "getcipher",
    "getmac",
    "getdigest",
    "getalgorithm",
    "get_cipher",
    "cipher_fetch",
    "openssl::hmac.hexdigest",
    "openssl::hmac.digest",
    "openssl::cipher.new",
    "hashlib.new",
    "digest.new",
    "createsign",
    "createverify",
    "createecdh",
    "getdiffiehellman",
    "creatediffiehellmangroup",
    "generatekeypair",
    "generatekeypairsync",
    "hashalgorithm.create",
    "symmetricalgorithm.create",
    "asymmetricalgorithm.create",
    "messagedigest::from_name",
    "cipher::from_name",
    "get_digestbyname",
    "get_cipherbyname",
    "hash_init",
];
/// Calls that only turn the text of a literal into another type.
const CONVERSIONS: &[&str] = &[
    "str",
    "string",
    "text",
    "bytes",
    "byte",
    "bytearray",
    "bytestring",
    "buffer",
    "from",
    "into",
    "of",
    "some",
    "box",
    "new",
    "encode",
    "decode",
    "getbytes",
    "to_string",
    "tostring",
    "tochararray",
    "securestring",
    "secret",
    "secretstr",
    "secretstring",
    "b64decode",
    "b64encode",
    "fromhex",
    "unhexlify",
    "hex",
    "trim",
    "strip",
    "format",
    "concat",
    "literal",
    "constant",
    "value",
    "char",
    "cstring",
];
/// Calls whose first argument is the name of a value and not the value.
const LOOKUP_CALLS: &[&str] = &[
    "get",
    "getenv",
    "lookupenv",
    "getproperty",
    "getstring",
    "getparameter",
    "getheader",
    "getorelse",
    "getordefault",
    "env",
    "var",
    "fetch",
    "input",
    "prompt",
    "getpass",
    "readline",
    "readpassword",
    "open",
    "join",
    "path",
    "file",
    "readfile",
    "readfilesync",
    "read_text",
    "read_to_string",
    "include_str",
    "include_bytes",
    "resolve",
];

/// Calls whose first argument names a setting or an option and whose second
/// can be the value it has otherwise. Those of [`LOOKUP_CALLS`] that take a
/// file or a text for a person are not among them.
fn is_setting_call(name: &str) -> bool {
    let exact = [
        "fetch",
        "env",
        "var",
        "string",
        "stringvar",
        "stringp",
        "stringvarp",
        "option",
        "opt",
        "opts",
        "flag",
        "arg",
        "argument",
        "add_argument",
        "add_option",
        "addoption",
        "addargument",
        "option_env",
        "formvalue",
        "postformvalue",
        "config",
        "conf",
        "setting",
        "secret",
        "param",
        "parameter",
        "value",
        "read",
        "dig",
        "str",
    ];
    let name = name.to_ascii_lowercase();
    exact.contains(&name.as_str())
        || name.starts_with("get")
        || ["env", "config", "setting", "default", "orelse"].iter().any(|w| name.contains(w))
}

/// Calls whose argument, or whose block, is what the value before them is
/// when it is missing: `env::var("DB_PASSWORD").unwrap_or("x")`.
fn gives_default(name: &str) -> bool {
    let name: String = name.chars().filter(|c| *c != '_').collect::<String>().to_ascii_lowercase();
    let exact = ["or", "unwrapor", "unwraporelse", "mapor", "maporelse", "orelseget", "ifempty", "ifblank", "ifnull", "getorput", "getor"];
    // Not `ok_or_else`, which makes an error.
    let ends = ["orelse", "default", "defaultvalue", "defaultvaluet", "defaultto"].iter().any(|w| name.ends_with(w));
    exact.contains(&name.as_str()) || (ends && !name.starts_with("ok"))
}

/// Calls that take a value and, after it, what it is when it is missing:
/// `cmp.Or(os.Getenv("DB_PASSWORD"), "x")`.
fn takes_default(name: &str) -> bool {
    let name: String = name.chars().filter(|c| *c != '_').collect::<String>().to_ascii_lowercase();
    ["or", "nvl"].contains(&name.as_str())
        || [
            "orelse",
            "default",
            "coalesce",
            "nonnullelse",
            "firstnonnull",
            "nonempty",
            "nonblank",
            "ifnull",
            "ifempty",
            "ifblank",
            "fallback",
        ]
        .iter()
        .any(|w| name.contains(w))
}

/// Calls that answer yes or no about their argument.
fn asks(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let starts = ["is_", "has", "starts", "ends", "eq", "contains", "include", "match"].iter().any(|w| name.starts_with(w));
    starts || ["any", "all", "test", "in_array", "strcmp", "strcasecmp", "compare", "compareto", "indexof", "find"].contains(&name.as_str())
}

/// Whether the argument or the member `name` holds what another value is when
/// it is missing: `default="x"`.
fn is_default_name(name: &str) -> bool {
    let name: String = name.chars().filter(|c| !matches!(c, '_' | '-' | ':')).collect::<String>().to_ascii_lowercase();
    ["fallback", "initial", "initialvalue", "dflt"].contains(&name.as_str())
        || (name.starts_with("default") && name.len() <= 14)
        || name.ends_with("default")
}

/// Whether a name with a secret word in it has one that means nothing else:
/// `pass`, `token` and `seed` do.
fn is_sure(name: &str) -> bool {
    let flat = name.replace(['_', '-', '.'], "").to_ascii_lowercase();
    ["password", "passwd", "passwort", "pwd", "passphrase", "passcode", "secret", "apikey", "mnemonic", "pepper"]
        .iter()
        .any(|w| flat.contains(w))
}

/// Calls that take a text for a person, or a pattern to look for.
const MESSAGE_CALLS: &[&str] = &[
    "ok_or",
    "expect",
    "context",
    "with_context",
    "map_err",
    "bail",
    "panic",
    "die",
    "abort",
    "exit",
    "fail",
    "ensure",
    "anyhow",
    "println",
    "eprintln",
    "print",
    "printf",
    "puts",
    "echo",
    "contains",
    "starts_with",
    "startswith",
    "ends_with",
    "endswith",
    "split",
    "strip_prefix",
    "strip_suffix",
    "trim_end_matches",
    "trim_start_matches",
    "replace",
    "replacen",
    "indexof",
    "matches",
    "compile",
    "regex",
    "regexp",
    "log",
    "info",
    "warn",
    "warning",
    "debug",
    "trace",
    "fatal",
    "fatalf",
    "errorf",
    "assert",
    "unreachable",
    "todo",
    "describe",
    "it",
    "test",
];

/// The last name of a callee, `load` of `keystore.load`.
fn last_name(callee: &str) -> &str {
    callee.rsplit(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '$'))).find(|w| !w.is_empty()).unwrap_or_default()
}

/// Whether one of [`KEYED_CALLS`] is in `lower`. Names are short and the list is
/// long: one pass over the name, not one for each entry.
fn has_keyed_call(lower: &str) -> bool {
    let b = lower.as_bytes();
    (0..b.len()).any(|i| KEYED_CALLS.iter().any(|k| k.as_bytes().first() == Some(&b[i]) && b[i..].starts_with(k.as_bytes())))
}

/// Calls that take a password by its place, and how many arguments come before
/// it: `mysqli_connect(host, user, "...")`.
const PASSWORD_AT: &[(&str, usize)] = &[
    ("basic_auth", 1),
    ("ftp_login", 2),
    ("getconnection", 2),
    ("httpbasicauth", 1),
    ("httpdigestauth", 1),
    ("ldap_bind", 2),
    ("login", 1),
    ("mysql_connect", 2),
    ("mysql_real_connect", 3),
    ("mysqli", 2),
    ("mysqli_connect", 2),
    ("networkcredential", 1),
    ("pdo", 2),
    ("plainauth", 2),
    ("setbasicauth", 1),
];

/// The words that a call starts with whose argument is a value:
/// `.withToken("...")`, `useSeed("...")`.
const SETTER_WORDS: &[&str] = &["set", "with", "use", "using", "add", "and", "assign", "provide", "put", "supply", "update"];

/// What the call `callee` does with its literals. `before` is the word before
/// it (`new`, or a type in `HMAC<SHA256> h("...")`), `base` the first call of
/// the chain that it goes on.
fn callee(callee: &str, before: &str, base: &str) -> Callee {
    let name = last_name(callee);
    let lower = callee.to_ascii_lowercase();
    let last = name.to_ascii_lowercase();
    let part = |text: &str| {
        let lower = text.to_ascii_lowercase();
        has_keyed_call(&lower)
            || name_words(text).iter().any(|w| KEYED_WORDS.contains(&w.as_str()))
            || KEYED_CAPITALS.iter().any(|k| text.contains(k))
    };
    let selects = SELECTING_CALLS.iter().any(|c| lower.ends_with(c));
    let looks_up = LOOKUP_CALLS.contains(&last.as_str());
    // Nor do those that look at a text take a key: `refuse_private_key(text)`.
    let first = name_words(name).into_iter().next().unwrap_or_default();
    if ["refuse", "reject", "parse", "scan", "print", "log", "test", "count", "mask", "redact", "is", "has", "find"]
        .contains(&first.as_str())
    {
        return Callee { looks_up, compares: last == "isequal", ..Callee::default() };
    }
    // `matches!(password, "x")` of Rust, and not the `matches` of a pattern.
    if last == "matches" && lower.ends_with('!') {
        return Callee { compares: true, asserts: true, message: true, ..Callee::default() };
    }
    // What a message says is no key, wherever it stands.
    if MESSAGE_CALLS.contains(&last.as_str()) || lower.ends_with("regex::new") || last.ends_with("error") || last.ends_with("exception") {
        return Callee { message: true, ..Callee::default() };
    }
    // `HMAC<SHA1> h("...")`: a type, and not a word of a sentence.
    let type_before = before.contains(|c: char| c.is_ascii_uppercase()) && {
        let lower = before.to_ascii_lowercase();
        has_keyed_call(&lower)
    };
    // `new SignJWT(claims).setProtectedHeader(...).sign("...")`.
    let signs = matches!(last.as_str(), "sign" | "verify");
    let of_token = |text: &str| ["jwt", "jws", "jwe", "jose", "jsonwebtoken"].iter().any(|k| text.to_ascii_lowercase().contains(k));
    let keyed = part(callee) || type_before || (KEYED_METHODS.contains(&last.as_str()) && part(base)) || (signs && of_token(base));
    // `.setPassword("...")`, `password.equals("...")`, but not `getSecret("name")`.
    let sets = |words: &[String]| {
        let first = words.first().map_or("", String::as_str);
        words.len() > 1 && (SETTER_WORDS.contains(&first) || words[1..].iter().any(|w| w == "with"))
    };
    let of_secret = match last.as_str() {
        // `password.append("...")`: what is put into it is a part of it.
        "append" | "push_str" | "assign" | "concat" => {
            let receiver = last_name(callee.rsplit_once(name).map_or("", |(before, _)| before));
            is_sure(receiver) && named_secret(receiver) == Named::Secret
        }
        "equals" | "equalsignorecase" | "contentequals" | "compareto" | "eq" => {
            // Other characters can stand after the name.
            let receiver = callee.rsplit_once(name).map_or("", |(before, _)| before);
            named_secret(last_name(receiver)) == Named::Secret
        }
        _ => {
            let words = name_words(name);
            let first = words.first().map_or("", String::as_str);
            let reads = [
                "get", "read", "load", "fetch", "next", "prompt", "input", "delete", "remove", "list", "describe", "require", "ensure",
                "no",
            ];
            // `token("ident")` and `parse_pin("...")` are no setters.
            !reads.contains(&first) && named_call(name) == Named::Secret && (is_sure(name) || sets(&words))
        }
    };
    // `.withSigningKey("...")`, but not `.setKey("name")` of a map.
    let sets_key = named_call(name) == Named::Key && {
        let words = name_words(name);
        sets(&words) && words.iter().any(|w| w == "access" || CRYPTO_KEY_WORDS.contains(&w.as_str()))
    };
    let mark = match (of_secret, keyed) {
        (true, _) => Named::Secret,
        _ if keyed || sets_key => Named::Key,
        _ => Named::No,
    };
    // What is copied into a password is one, as what is compared with it.
    let asserts = matches!(last.as_str(), "assert_eq" | "assert_ne");
    let writes = ["sprintf", "snprintf"].iter().any(|w| last.ends_with(w));
    let compares = ["cmp", "compare", "equal", "verify", "cpy", "memmove", "strcat", "streq", "strne"].iter().any(|c| last.contains(c))
        || matches!(last.as_str(), "eq" | "in_array")
        || last.ends_with("_eq")
        || asserts;
    let names = last.ends_with("name");
    // `import { sign } from "jsonwebtoken"`: the name alone, called.
    let defines = ["def", "function", "func", "fn", "fun"].contains(&before.trim());
    let later = if matches!(callee, "sign" | "verify") && !defines { Named::Key } else { Named::No };
    let token = ["sign", "verify", "encode", "decode", "token", "jwt"].iter().any(|c| last.contains(c));
    let password_at = PASSWORD_AT.iter().find(|(name, _)| *name == last).map_or(0, |(_, n)| *n);
    Callee { mark, selects, looks_up, compares, asserts, writes, names, message: false, later, token, password_at }
}

/// What a name that was read says of its value.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Known {
    named: Named,
    /// It is the value itself, and not one that was made from it: what stands
    /// in for it is a secret also when it reads like an algorithm.
    itself: bool,
}

impl Known {
    fn of(named: Named) -> Self {
        Known { named, itself: named != Named::No }
    }
}

/// An open bracket, or the text outside of all.
#[derive(Clone, Default)]
struct Frame {
    open: u8,
    /// What the literals in it are, from the call or the name before it.
    mark: Named,
    /// What the value being read is, from the name before it in this frame.
    named: Named,
    /// `named` is from the name `key` alone, which can be that of a map: it
    /// does not hold in brackets.
    weak: bool,
    /// The value is that of `key`, `name` or `id`.
    of_name: bool,
    /// The next literal is compared with something else.
    other: bool,
    /// Its literals count in the first argument only: `key = f("...", "...")`.
    weak_call: bool,
    /// `named` holds only for a literal right after this place, unless it is 0:
    /// `` `crypto_key`: one of `A` and `B` `` is a sentence. A secret name lets
    /// go of what is in backticks only.
    direct: usize,
    /// `named` holds for the next argument only.
    one_argument: bool,
    /// `named` holds for the next literal only (a comparison).
    one_literal: bool,
    /// The next argument is the value of a name given as a literal.
    next: Named,
    /// Names before a comma: `user, password = "a", "b"`.
    listed: Named,
    callee: Callee,
    /// The text of the callee, for a call that goes on after the bracket: of
    /// a chain the first one.
    name: Range<usize>,
    /// The callee of this bracket itself.
    own: Range<usize>,
    /// Still in the first argument.
    first: bool,
    /// `?` without its `:`.
    conditions: u32,
    /// The name before the value says that it is one of an algorithm.
    about: bool,
    /// It is one of [`HASH_WORDS`].
    of_hash: bool,
    /// An earlier literal named an algorithm.
    algorithm: bool,
    /// `key="password"` was read: this is what the `value` after it is.
    value: Named,
    /// The body of a function or a block: what is around it does not count.
    block: bool,
    /// An index (`cfg["secret"]`): its literal is a name.
    index: bool,
    line: usize,
    /// The setting or variable with a secret name that the expression read:
    /// `process.env.DB_PASSWORD`, `getenv("DB_PASSWORD")`.
    read: Known,
    /// `read`, once `||`, `??`, `or`, `?:` or the like came after it: what
    /// follows is the value it has otherwise.
    default: Known,
    /// A word was before `default`, which a sentence has too.
    by_word: bool,
    /// The secret name of a setting or an option that is given as a literal
    /// here: `default="x"` is its value.
    option: Named,
    /// Values of `default` that came before such a name, or without one.
    defaults: Vec<Range<usize>>,
    /// The value being read is one of `default`.
    of_default: bool,
    /// An operator came in this argument, or in this member of an object.
    keyed: bool,
    /// The block of a call that [`gives_default`]: its literals count.
    gives: bool,
    /// An annotation or attribute (`#[arg(...)]`, `@Option(...)`), whose
    /// defaults are those of the name after it.
    annotation: bool,
    /// The body of a function that gives a secret: what its `return` says.
    returns: Named,
    /// The same for one that gives what its last expression is, as in Rust:
    /// `fn password() -> String { "x".into() }`.
    tail: Named,
    /// The block after a secret name, which can hold a getter:
    /// `Password { get { return "x"; } }`.
    property: Named,
    /// `named` is what a function gives, and not from a name before an operator.
    given: bool,
    /// `named` holds up to the end of the next bracket: `password in ("x",)`.
    one_bracket: bool,
    /// What the call or the index that was closed last looked up or tests:
    /// `r.FormValue("password") == "x"`, `expect(password).toBe("x")`.
    asked: Named,
    /// How many arguments came before this one.
    arguments: usize,
    /// A name that [`is_sure`] is in this argument.
    sure: bool,
    /// Literals in the arguments of a call that compares, or that makes a
    /// token, until something says that they are secret.
    held: Vec<Range<usize>>,
    /// An argument of a call that compares is a secret.
    compared: bool,
}

/// Calls of tests whose argument is what the chain after them looks at.
const TESTED_BY: &[&str] = &["expect", "assertThat", "when", "given"];
/// What it is compared with, or is made to give: `expect(password).toBe("x")`,
/// `when(cfg.getPassword()).thenReturn("x")`.
const TESTS: &[&str] = &[
    "toBe",
    "toEqual",
    "toStrictEqual",
    "toMatch",
    "toContain",
    "toHaveValue",
    "equal",
    "equals",
    "eql",
    "eq",
    "isEqualTo",
    "thenReturn",
    "willReturn",
];

/// The most defaults that wait for a name.
const MAX_DEFAULTS: usize = 64;

impl Frame {
    /// Whether this argument is the message of an `assert_eq!`.
    fn is_message(&self) -> bool {
        self.callee.asserts && self.arguments > 1
    }

    /// `named` for the value that starts here, as after `password =`.
    fn gives(&mut self, named: Named, one_literal: bool) {
        (self.named, self.one_literal, self.one_argument, self.one_bracket) = (named, one_literal, false, false);
        (self.weak, self.about, self.of_hash, self.of_name, self.direct) = (false, false, false, false, 0);
        self.given = named != Named::No;
    }

    /// At the start of a comment: its text is not what a function gives.
    fn pause(&mut self) -> (Named, bool) {
        let before = (self.named, self.one_literal);
        if self.given {
            self.named = Named::No;
        }
        before
    }

    /// At the end of the comment. What waited for one literal still does.
    fn resume(&mut self, (named, one_literal): (Named, bool)) {
        if self.given || one_literal {
            (self.named, self.one_literal) = (named, one_literal);
        }
    }

    /// Whether what is open here decides about the text that follows.
    fn says(&self) -> bool {
        self.mark.max(self.named).max(self.option).max(self.read.named).max(self.default.named).max(self.returns).max(self.property)
            != Named::No
            || self.callee.password_at > 0
    }
}

/// Brackets deeper than this are not told apart.
const MAX_DEPTH: usize = 1024;
/// A call that is still open after so many lines was misread.
const MAX_CALL_LINES: usize = 200;

/// The literal that opens at `i`: its content, and where the text goes on.
struct Literal {
    content: Range<usize>,
    end: usize,
    closed: bool,
    lines: bool,
}

/// Finds literals, and remembers where the next closing mark is, so that a
/// text of opening ones is not searched to its end for each.
struct Literals<'a> {
    s: &'a str,
    /// By the kind of the closing mark: where the last search began, and what
    /// it found.
    found: [(usize, Option<usize>); 12],
}

impl<'a> Literals<'a> {
    fn new(s: &'a str) -> Self {
        Literals { s, found: [(usize::MAX, None); 12] }
    }

    fn find(&mut self, kind: usize, mark: &str, from: usize) -> Option<usize> {
        let (at, hit) = self.found[kind];
        if at <= from && hit.is_none_or(|h| h >= from) {
            return hit;
        }
        let hit = self.s[from..].find(mark).map(|i| i + from);
        self.found[kind] = (from, hit);
        hit
    }

    /// The literal at `i`, if one opens there. `prefix` is the word that ends
    /// at `i`.
    fn at(&mut self, i: usize, prefix: &str) -> Option<Literal> {
        let b = self.s.as_bytes();
        let q = b[i];
        // `r"..."` and `r#"..."#`.
        if q == b'#' {
            let hashes = b[i..].iter().take(8).take_while(|&&c| c == b'#').count();
            if !matches!(prefix, "r" | "br" | "cr") || b.get(i + hashes) != Some(&b'"') || hashes > 7 {
                return None;
            }
            let start = i + hashes + 1;
            let end = self.find(3 + hashes, &format!("\"{}", &"########"[..hashes]), start)?;
            return Some(Literal { content: start..end, end: end + 1 + hashes, closed: true, lines: true });
        }
        if q == b'\'' {
            let word = |c: &u8| c.is_ascii_alphanumeric() || *c == b'_';
            // `it's`; a prefix as in `b'...'` is not one.
            let prefixes = ["b", "r", "u", "f", "l", "x", "n", "e", "rb", "br", "fr", "rf", "ur", "u8", "q"];
            if !prefix.is_empty() && !prefixes.contains(&prefix.to_ascii_lowercase().as_str()) {
                return None;
            }
            // A lifetime of Rust: `&'a str`, `<'a, 'static>`.
            let name = b[i + 1..].iter().take(32).take_while(|c| word(c)).count();
            let after = b.get(i + 1 + name);
            let before = b[..i].iter().rev().find(|c| **c != b' ');
            // `quote!('a)`, `dyn 'a + T`.
            let bound = name < 3 && matches!(after, Some(b')' | b'}' | b';')) || b[(i + 1 + name).min(b.len())..].starts_with(b" + ");
            if name > 0 && bound && name < 8 {
                return None;
            }
            if name > 0
                && after != Some(&b'\'')
                && (matches!(before, Some(b'&' | b'<' | b'+'))
                    || (matches!(after, Some(b'>' | b',' | b':')) && (name == 1 || &b[i + 1..i + 1 + name] == b"static")))
            {
                return None;
            }
        }
        if q != b'`' && b[i..].starts_with(&[q, q, q]) {
            let kind = usize::from(q == b'"');
            return self.find(kind, if q == b'"' { "\"\"\"" } else { "'''" }, i + 3).map(|end| Literal {
                content: i + 3..end,
                end: end + 3,
                closed: true,
                lines: true,
            });
        }
        if q == b'`' {
            return self.find(2, "`", i + 1).map(|end| Literal { content: i + 1..end, end: end + 1, closed: true, lines: true });
        }
        let mut at = i + 1;
        while at < b.len() && b[at] != b'\n' {
            match b[at] {
                b'\\' => at += 2,
                c if c == q => return Some(Literal { content: i + 1..at, end: at + 1, closed: true, lines: false }),
                _ => at += 1,
            }
        }
        let end = boundary(self.s, at.min(b.len()));
        Some(Literal { content: i + 1..end, end, closed: false, lines: false })
    }
}

/// The text of a literal that may stay in a call that takes a key.
fn is_plain_name(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 64
        && text.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b':' | b'/' | b'+' | b'-'))
        && !is_random(text)
}

/// Whether `text` is only made of the values of others: `{prefix}{body}`,
/// `${NAME}`.
fn is_template(text: &str) -> bool {
    let mut rest = text;
    while let Some(open) = rest.find('{') {
        let Some(close) = rest[open..].find('}').map(|i| i + open) else { return false };
        let name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '?' | '#');
        if rest[..open].contains(char::is_alphanumeric) || !rest[open + 1..close].chars().all(name) {
            return false;
        }
        rest = &rest[close + 1..];
    }
    rest.len() < text.len() && !rest.contains(char::is_alphanumeric)
}

/// Whether `text` names a file, which a key can be in.
fn is_key_path(text: &str) -> bool {
    let part = |p: &str| p.len() < MIN_RANDOM && p.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));
    if text.matches('/').count() > 1 && text.split('/').all(part) && !is_random(text) {
        return true;
    }
    let ends = [
        ".toml",
        ".json",
        ".yaml",
        ".yml",
        ".txt",
        ".env",
        ".conf",
        ".cfg",
        ".ini",
        ".xml",
        ".cnf",
        ".properties",
        ".pem",
        ".key",
        ".crt",
        ".cer",
        ".der",
        ".pfx",
        ".p12",
        ".jks",
        ".pub",
        ".keystore",
        ".bks",
        ".jceks",
    ];
    ends.iter().any(|e| text.len() > e.len() && text.ends_with(e)) && !text.contains(char::is_whitespace) && !is_random(text)
}

/// The place of [`Context`] after which the text is read with `before` in
/// front.
#[derive(Clone, Debug)]
struct Place {
    at: usize,
    /// Text that opens what is open here.
    before: String,
    /// The end of a long literal that starts here, and its quotes.
    literal: Option<(usize, String)>,
}

/// Which quotation marks to pass over: the first `'` or `"` of a line has no
/// partner when a comment or a regular expression holds it.
#[derive(Clone, Copy, Default)]
struct Pass {
    single: bool,
    double: bool,
}

/// Rules 3 and 4 in code: the literals that are the value of a name that says
/// it is secret, up to the end of the statement, and those in the arguments of
/// a call that takes a key. It knows no language, only what quotation marks,
/// brackets and operators mean in most; what it misreads, it masks.
struct Reader<'a> {
    s: &'a str,
    stack: Vec<Frame>,
    /// Brackets open beyond [`MAX_DEPTH`].
    too_deep: usize,
    open: [usize; 3],
    line: usize,
    spans: Vec<Range<usize>>,
    /// A quotation mark had no partner in its line.
    odd: bool,
    places: Option<Vec<Place>>,
    /// Defaults in an annotation, until the name after it is read.
    annotated: Vec<Range<usize>>,
    /// The last long literal that is masked: its end, what is open around
    /// it, and what opens it.
    within: (usize, String, String),
}

/// The most places a [`Context`] keeps.
const MAX_PLACES: usize = 1 << 16;
/// The distance between two places in one long line.
const PLACE_STEP: usize = 256;

impl<'a> Reader<'a> {
    fn new(s: &'a str, record: bool) -> Self {
        Reader {
            s,
            stack: vec![Frame { first: true, ..Frame::default() }],
            too_deep: 0,
            open: [0; 3],
            line: 0,
            spans: Vec::new(),
            odd: false,
            places: record.then(Vec::new),
            annotated: Vec::new(),
            within: Default::default(),
        }
    }

    fn top(&mut self) -> &mut Frame {
        self.stack.last_mut().expect("the text outside of all brackets")
    }

    fn push(&mut self, mut f: Frame) {
        if self.stack.len() >= MAX_DEPTH {
            self.too_deep += 1;
            return;
        }
        self.open[kind(f.open)] += 1;
        f.line = self.line;
        f.first = true;
        self.stack.push(f);
    }

    /// Closes the innermost bracket that `close` closes, and those in it.
    /// `floor` brackets stay open: a comment does not close what is outside.
    fn pop(&mut self, close: u8, floor: usize) -> Option<Frame> {
        if self.too_deep > 0 {
            self.too_deep -= 1;
            return None;
        }
        let open = match close {
            b')' => b'(',
            b']' => b'[',
            _ => b'{',
        };
        if self.open[kind(open)] == 0 {
            return None;
        }
        while self.stack.len() > floor.max(1) {
            let f = self.stack.pop()?;
            self.open[kind(f.open)] -= 1;
            if f.open == open {
                return Some(f);
            }
        }
        None
    }

    fn truncate(&mut self, len: usize) {
        while self.stack.len() > len.max(1) {
            if let Some(f) = self.stack.pop() {
                self.open[kind(f.open)] -= 1;
            }
        }
        self.too_deep = 0;
    }

    fn marked(&self) -> bool {
        self.stack.last().is_some_and(|f| f.mark.max(f.named) != Named::No)
    }

    /// The call that compares or makes a token whose argument the text here is,
    /// alone or converted: `equals("x".getBytes(), ...)`.
    fn holder(&mut self) -> Option<&mut Frame> {
        let s = self.s;
        for f in self.stack.iter_mut().rev().take(3) {
            if f.callee.compares || f.callee.token {
                return Some(f);
            }
            let own = last_name(&s[f.own.clone()]).to_ascii_lowercase();
            let converts = f.open == b'[' || f.open == b'(' && (own.is_empty() || CONVERSIONS.contains(&own.as_str()));
            if !converts {
                return None;
            }
        }
        None
    }

    fn hold(&mut self, r: &Range<usize>) {
        if let Some(f) = self.holder().filter(|f| f.held.len() < MAX_DEFAULTS && !f.is_message()) {
            f.held.push(r.clone());
        }
    }

    /// `HS256` was read: the literals of the call it is in are its key.
    fn of_token(&mut self) {
        let held = match self.stack.iter_mut().rev().take(4).find(|f| f.open == b'(') {
            Some(f) if f.callee.token => {
                f.mark = f.mark.max(Named::Key);
                std::mem::take(&mut f.held)
            }
            _ => return,
        };
        held.into_iter().for_each(|r| self.mask(r));
    }

    /// At the end of an argument, or of the call: was a secret in it?
    fn end_of_argument(f: &mut Frame) {
        f.compared |= f.callee.compares && f.read.named == Named::Secret && (!f.callee.asserts || f.sure && !f.is_message());
    }

    /// Sets what the text in the innermost bracket has read, and returns what
    /// it was.
    fn known(&mut self, to: (Known, Known, Named)) -> (Known, Known, Named) {
        let f = self.top();
        (std::mem::replace(&mut f.read, to.0), std::mem::replace(&mut f.default, to.1), std::mem::replace(&mut f.option, to.2))
    }

    /// After an operator or a word for "or else".
    fn or_else(&mut self, itself: bool) {
        let f = self.top();
        let read = Known { itself: f.read.itself && itself, ..f.read };
        f.default = f.default.max(read);
        f.by_word = false;
    }

    /// What a bracket that was closed says of the expression it is part of.
    fn closed(&mut self, f: &mut Frame) {
        Self::end_of_argument(f);
        if f.compared {
            std::mem::take(&mut f.held).into_iter().for_each(|r| self.mask(r));
        }
        let own = last_name(&self.s[f.own.clone()]);
        let mut asked = if TESTED_BY.contains(&own) { f.read.named } else { Named::No };
        let mut read = f.read;
        if f.open == b'(' && !f.callee.message {
            // `getenv("DB_PASSWORD")`, `Arg::new("password")`.
            let setting = own.is_empty() || is_setting_call(own) || takes_default(own) || gives_default(own);
            read = read.max(Known { named: f.option, itself: true });
            if setting && !own.is_empty() {
                asked = asked.max(if f.sure { f.option } else { Named::No });
            }
            read.itself &= setting || CONVERSIONS.contains(&own.to_ascii_lowercase().as_str());
        } else if f.index {
            read = Known { named: f.option.max(f.read.named), itself: f.option != Named::No };
        } else {
            read = Known::default();
        }
        if f.option != Named::No {
            for r in std::mem::take(&mut f.defaults) {
                self.mask(r);
            }
        }
        if f.annotation {
            self.annotated.append(&mut f.defaults);
        }
        let top = self.top();
        top.asked = asked;
        top.sure |= f.sure;
        if !f.callee.message {
            top.read = top.read.max(read);
        }
        // `names = {"-p", "--password"}`, and the calls in an attribute.
        if !f.block && !f.keyed && matches!(f.open, b'{' | b'[') && !f.index && top.open == b'(' {
            top.option = top.option.max(f.option);
        }
        if matches!(top.open, b'(' | b'[') && f.open == b'(' && top.defaults.len() < MAX_DEFAULTS {
            top.defaults.append(&mut f.defaults);
        }
    }

    /// A text that opens the brackets around, and says what they and the names
    /// before them mark.
    fn around(&self) -> String {
        let mut before = String::new();
        let name = |n: Named| match n {
            Named::No => "",
            Named::Key => "signing_key=",
            Named::Secret => "password=",
        };
        let from = self.stack.iter().position(Frame::says).unwrap_or(0);
        let mut around = Named::No;
        // The innermost ones, when there are too many to write down.
        let frames = &self.stack[from.max(self.stack.len().saturating_sub(16))..];
        for (n, f) in frames.iter().enumerate() {
            if f.open != 0 {
                let own = &self.s[f.name.clone()];
                let plain = own.len() <= 64 && own.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b':'));
                if f.returns != Named::No {
                    before.push_str(if f.returns == Named::Key { "getSigningKey()" } else { "getPassword()" });
                    before.push_str(if f.tail != Named::No { "->T" } else { "" });
                } else if f.property != Named::No {
                    before.push_str(if f.property == Named::Key { "byte[] SigningKey" } else { "string Password" });
                } else if f.block && !f.gives {
                    before.push_str("x=>");
                } else if f.callee.password_at > 0 && plain {
                    before.push_str(own);
                } else if f.mark > around {
                    // The call itself says which of its arguments is a name.
                    let known = f.open == b'(' && plain && callee(own, "", "").mark == f.mark;
                    before.push_str(if known { own } else { name(f.mark) });
                }
                if f.option != Named::No && f.open == b'{' && f.mark == Named::No {
                    before.push_str(if f.option == Named::Key { "\"signing_key\"" } else { "\"password\"" });
                }
                // Not `password={`, the start of a value in a connection string.
                if f.open == b'{' && before.ends_with('=') {
                    before.push(' ');
                }
                before.push(char::from(f.open));
                if f.option != Named::No && f.open == b'(' {
                    before.push_str(if f.option == Named::Key { "\"--signing-key\",0," } else { "\"--password\",0," });
                }
                if !f.first {
                    // The place of the argument counts for some calls.
                    let arguments = if f.callee.password_at > 0 { f.arguments.min(4) } else { 1 };
                    before.push_str(&"0,".repeat(arguments));
                }
                around = f.mark;
            }
            // Of a `tail` the function says it already.
            if f.named > around && f.named != f.tail {
                before.push_str(name(f.named));
            }
            let read = f.read.max(f.default);
            if read.named != Named::No {
                let name = match read.named {
                    Named::Key => "signing_key",
                    // `db_password (` would be a call that sets one, and
                    // `password X` at the start of a line a setting.
                    _ if n + 1 < frames.len() => "password",
                    _ => "db_password",
                };
                before.push_str(&if read.itself { name.to_string() } else { format!("made({name})") });
                before.push_str(if f.default.named != Named::No { "||" } else { " " });
            }
        }
        before
    }

    /// Keeps what is open at `at`, if a literal there would be masked.
    fn place(&mut self, at: usize) {
        let inside = at < self.within.0;
        let marked = inside || self.stack.iter().any(Frame::says);
        let known = self.places.as_ref().and_then(|p| p.last()).is_some_and(|p| !p.before.is_empty());
        if self.places.as_ref().is_none_or(|p| p.len() >= MAX_PLACES) || !(marked || known) {
            return;
        }
        let (before, literal) = if inside {
            (self.within.1.clone(), Some((self.within.0, self.within.2.clone())))
        } else {
            let mut before = if marked { self.around() } else { String::new() };
            // After a comma no word is the name's value, only a literal is:
            // `cookie: None,` and then `signature_schemes: ...`.
            let last = self.s.as_bytes()[at.saturating_sub(64)..at].iter().rfind(|c| !c.is_ascii_whitespace());
            if before.ends_with('=') && last == Some(&b',') {
                before.push_str("0,");
            }
            (before, None)
        };
        if let Some(places) = &mut self.places {
            places.push(Place { at, before, literal });
        }
    }

    /// Reads the text. Linear: every byte is passed once, but for the
    /// literals over more than one line, whose content is read as code too.
    fn read(&mut self, pass: Pass) {
        let s = self.s;
        let b = s.as_bytes();
        let mut literals = Literals::new(s);
        let mut skipped = pass;
        // The current name, with what it is a member of; the word before it;
        // the first call of a chain that goes on.
        let (mut name, mut word, mut base) = (0usize, 0..0, 0..0);
        // The last thing that can be a name before an operator.
        let mut last: Option<Range<usize>> = None;
        let mut last_literal = false;
        // `name type =`: where the `=` is, and what the name says.
        let mut typed: Option<(usize, Named)> = None;
        // Literals that a comparison follows.
        let mut compared: Option<Range<usize>> = None;
        // The ends of literals over more than one line.
        let mut closers: Vec<(usize, usize)> = Vec::new();
        // Where a comment starts, no bracket outside of it closes.
        let (mut floor, mut block_comment) = (0usize, false);
        // What the code around the comment has read: a sentence in between
        // says nothing of it.
        let mut outside = (Known::default(), Known::default(), Named::No);
        let mut resumes = (Named::No, false);
        let mut line_start = 0;
        // Where the text of the line starts, once looked up: a line of white
        // space before many comment marks must not be read again for each.
        let mut indent: Option<usize> = None;
        // The last character that is not white space.
        let mut before = 0u8;
        let mut placed = 0;
        // A function that gives a secret, and where its `(...)` ends; and one
        // that is the value of a name: `const getPassword = () => "x"`.
        let mut getter: Option<(Named, usize)> = None;
        let mut arrow: Option<(Named, usize)> = None;
        let mut i = 0;
        while i < b.len() {
            if closers.last().is_some_and(|c| c.0 <= i) {
                let c = closers.pop().unwrap_or_default();
                i = i.max(c.1);
                name = i;
                continue;
            }
            if self.places.is_some() && i - line_start >= PLACE_STEP && i - placed >= PLACE_STEP && self.marked() {
                placed = i;
                self.place(i);
            }
            let c = b[i];
            match c {
                b'\n' => {
                    if !block_comment && floor > 0 {
                        self.truncate(floor);
                        floor = 0;
                        self.known(outside);
                        self.top().resume(resumes);
                    }
                    self.line += 1;
                    crate::clock::tick();
                    i += 1;
                    line_start = i;
                    indent = None;
                    placed = i;
                    skipped = pass;
                    self.end_of_line(i, before, &s[word.clone()]);
                    compared = None;
                    typed = None;
                    self.place(i);
                    // `name\n.method(` goes on.
                    if !matches!(b.get(skip_spaces(b, i)), Some(b'.' | b'-' | b':')) {
                        name = i;
                    }
                    continue;
                }
                b' ' | b'\t' | b'\r' => {
                    let end = i;
                    i = skip_spaces(b, i + 1);
                    // `JWT.encode payload, "..."`, as Ruby has it.
                    let next = b.get(i).copied().unwrap_or(b'\n');
                    let argument = next.is_ascii_alphanumeric() || matches!(next, b'"' | b'\'' | b':' | b'$' | b'@');
                    if before == b'a' && argument && name < end && self.top().open != b'(' && !self.marked() {
                        let own = clip(&s[name..end]);
                        let c = if own.contains(['.', ':']) && !own.contains(' ') { callee(own, "", "") } else { Callee::default() };
                        if c.mark != Named::No {
                            let f = self.top();
                            (f.named, f.callee, f.first) = (Named::Key, c, true);
                        }
                    }
                    // `HMAC <SHA256>`, `hmac (`: the name goes on.
                    if !matches!(b.get(i), Some(b'(' | b'.' | b'\r' | b'\n')) && before != b'.' {
                        name = i;
                    }
                    continue;
                }
                // Not the division of Python (`n // 2`), nor an address.
                b'/' if b.get(i + 1) == Some(&b'/')
                    && floor == 0
                    && (!matches!(before, b':' | b'a' | b')' | b']') || first_text(b, line_start, &mut indent) >= i) =>
                {
                    floor = self.stack.len();
                    outside = self.known((Known::default(), Known::default(), Named::No));
                    resumes = self.top().pause();
                    i += 2;
                    name = i;
                    continue;
                }
                // `password /* of the test */ = "x"`.
                b'/' if b.get(i + 1) == Some(&b'*') && floor == 0 && operator_after_comment(b, i).is_some() => {
                    let eq = operator_after_comment(b, i).unwrap_or(i);
                    last_literal = false;
                    let own = last.take().filter(|r| b[r.end..i].iter().all(|c| matches!(c, b' ' | b'"' | b'\'')));
                    if typed.is_none() {
                        typed = own.map(|r| (eq, named_region(clip(&s[r])))).filter(|t| t.1 != Named::No);
                    }
                    (i, name) = (eq, eq);
                    continue;
                }
                b'/' if b.get(i + 1) == Some(&b'*') && floor == 0 => {
                    (floor, block_comment) = (self.stack.len(), true);
                    outside = self.known((Known::default(), Known::default(), Named::No));
                    resumes = self.top().pause();
                    i += 2;
                    name = i;
                    continue;
                }
                b'*' if block_comment && b.get(i + 1) == Some(&b'/') => {
                    self.truncate(floor);
                    (floor, block_comment) = (0, false);
                    self.known(outside);
                    self.top().resume(resumes);
                    i += 2;
                    name = i;
                    continue;
                }
                b'#' if floor == 0 && matches!(b.get(i + 1), Some(b' ')) && first_text(b, line_start, &mut indent) >= i => {
                    floor = self.stack.len();
                    outside = self.known((Known::default(), Known::default(), Named::No));
                    resumes = self.top().pause();
                }
                b'"' | b'\'' | b'`' | b'#' => {
                    // A quote after a backslash is inside a literal that was
                    // not recognised.
                    let escaped = i > 0 && b[i - 1] == b'\\';
                    let first = match c {
                        b'\'' => &mut skipped.single,
                        b'"' => &mut skipped.double,
                        _ => &mut false,
                    };
                    let prefix = if word.end == i { word.clone() } else { i..i };
                    let after_word = literal_name(b, &word, i);
                    let literal = if escaped || std::mem::take(first) { None } else { literals.at(i, &s[prefix.clone()]) };
                    let Some(l) = literal else {
                        // Not the apostrophe of `it's`.
                        let inside = !prefix.is_empty() && b.get(i + 1).is_some_and(u8::is_ascii_alphanumeric);
                        self.odd |= c != b'#' && !escaped && !inside;
                        i += 1;
                        name = i;
                        continue;
                    };
                    self.odd |= !l.closed;
                    let long = l.end - i >= PLACE_STEP || l.lines && s[l.content.clone()].contains('\n');
                    if self.places.is_some() && self.within.0 <= i && long && self.marked() {
                        self.within = (l.end, self.around(), s[i..l.content.start].to_string());
                        placed = i;
                        self.place(i);
                    }
                    // `password "..."`, `#define AES_KEY "..."`, `IDENTIFIED BY '...'`.
                    // Not in backticks: that is a word of a sentence.
                    if !last_literal && c != b'`' && !self.marked() && after_word.end > after_word.start {
                        let of = &s[after_word.clone()];
                        let by = of.eq_ignore_ascii_case("by")
                            && s[clip_at(s, after_word.start, 16)..after_word.start].to_ascii_lowercase().ends_with("identified ");
                        let named = if by { Named::Secret } else { named_secret(clip(of)) };
                        let option = after_word.start > 0 && b[after_word.start - 1] == b'-';
                        let sure = by || option || is_sure(of);
                        if (named == Named::Secret && sure) || (named == Named::Key && !of.contains('-') && name_words(clip(of)).len() > 1)
                        {
                            let f = self.top();
                            (f.named, f.one_literal) = (named, true);
                        }
                    }
                    // `ENV.fetch "DB_PASSWORD", "x"`: a call without brackets.
                    let called = after_word.end > after_word.start && last_name(&s[after_word.clone()]) == "fetch";
                    if called && !self.marked() && b.get(skip_spaces(b, l.end)) == Some(&b',') {
                        self.top().next = named_secret(last_name(&s[l.content.clone()]));
                    }
                    if c == b'`' {
                        self.tag(&l);
                    }
                    // `"x" == $_POST["password"]`.
                    if self.top().index && named_secret(clip(&s[l.content.clone()])) == Named::Secret {
                        if let Some(r) = compared.take().filter(|r| is_comparison(&b[r.end..l.content.start])) {
                            self.mask(r);
                        }
                    }
                    self.literal(&l);
                    if l.closed && !l.content.is_empty() {
                        compared = Some(l.content.clone());
                    }
                    last = Some(l.content.clone());
                    last_literal = true;
                    before = c;
                    // Quotation marks over lines can be misread: the content
                    // is read as code as well, and so are the expressions of
                    // `f"{sign('...')}"`.
                    let lines = l.lines && s[l.content.clone()].contains('\n');
                    let code = if lines { Some(l.content.start) } else { interpolation(s, &l) };
                    if let Some(from) = code {
                        closers.push((l.content.end, l.end));
                        i = from;
                        (last, last_literal, compared) = (None, false, None);
                    } else {
                        i = l.end;
                    }
                    name = i;
                    word = i..i;
                    continue;
                }
                // `%q(...)`, `%{...}` of Ruby, where a value stands.
                b'%' if self.marked() && !matches!(before, b'a' | b')' | b']') && percent_literal(&b[i..]).is_some() => {
                    let (open, len) = percent_literal(&b[i..]).unwrap_or_default();
                    let l = Literal { content: i + open..i + open + len, end: i + open + len + 1, closed: true, lines: false };
                    self.literal(&l);
                    (last, last_literal) = (Some(l.content), true);
                    before = b'"';
                    i = l.end;
                    name = i;
                    word = i..i;
                    continue;
                }
                // `Password { get; set; } = "x"`.
                b'{' if accessors(b, i).is_some() => {
                    let eq = accessors(b, i).unwrap_or(i);
                    let of = &b[word.end.min(i)..i];
                    if of.len() <= 64 && of.iter().all(u8::is_ascii_whitespace) {
                        typed = Some((eq, named_region(clip(&s[word.clone()])))).filter(|t| t.1 != Named::No);
                    }
                    let lines = b[i..eq].iter().filter(|c| **c == b'\n').count();
                    if lines > 0 {
                        self.line += lines;
                        (line_start, indent) = (eq, None);
                    }
                    (i, name, before) = (eq, eq, b'}');
                    last = None;
                    last_literal = false;
                    continue;
                }
                b'(' | b'[' | b'{' => {
                    let index =
                        c == b'[' && i > 0 && (b[i - 1].is_ascii_alphanumeric() || matches!(b[i - 1], b'_' | b')' | b']' | b'"' | b'\''));
                    let mut f = Frame { open: c, index, ..Frame::default() };
                    let outer = self.stack.last().map_or(Known::default(), |f| f.read);
                    f.weak_call = self.stack.last().is_some_and(|f| f.weak_call || (f.weak && f.mark == Named::No && c == b'('));
                    if c == b'(' && i > name {
                        let end = name + s[name..i].trim_end().len();
                        let own = clip(&s[name..end]);
                        // `the secret (a label ...`: a sentence.
                        // `function getPassword () {` is none.
                        let of_code = own.contains(['.', ':', '_'])
                            || (named_secret(own) != Named::No && own.chars().skip(1).any(char::is_uppercase));
                        let text = end < i && !matches!(b.get(i + 1), Some(b'"' | b'\'' | b')')) && !of_code;
                        if !text {
                            f.callee = callee(own, clip(&s[word_before(b, name)]), &s[base.clone()]);
                            // `return "", errors.New("...")` of Go gives a message too.
                            f.callee.message |= own == "errors.New" && self.top().given;
                        }
                        let tested = !text && TESTED_BY.contains(&&s[base.clone()]) && self.top().asked == Named::Secret;
                        if tested && TESTS.contains(&last_name(own)) {
                            f.callee.mark = Named::Secret;
                        }
                        f.own = if text { i..i } else { end - own.len()..end };
                        // `"x".equals(password)`.
                        if let Some(r) = compared.clone().filter(|r| f.callee.compares && is_receiver(&b[r.end.min(name)..name], own)) {
                            f.held.push(r);
                        }
                        f.name = if text {
                            i..i
                        } else if base.is_empty() {
                            end - own.len()..end
                        } else {
                            base.clone()
                        };
                    }
                    // `auth=("bob", "x")` of Python.
                    if c == b'(' && s[..i].ends_with("auth=") {
                        f.callee.password_at = 1;
                    }
                    // `key.is_none() || name.contains("magma")`: no value.
                    let asks = (c == b'(' && asks(last_name(&s[f.own.clone()]))) || (self.top().by_word && b.get(i + 1) == Some(&b'`'));
                    let around = self.stack.last().map_or(Named::No, |f| {
                        // Of a key, `{` opens a map: `"private_key": {"algorithm": ...`.
                        let named = if (f.weak && c != b'(') || (f.named == Named::Key && c == b'{') { Named::No } else { f.named };
                        f.mark.max(named)
                    });
                    // `password || String::from("x")`: the first argument.
                    if !asks && !index && c != b'{' {
                        let default = self.top().default;
                        f.default = Known { itself: false, ..default };
                    }
                    // `=> {` and `) {` open a block, `'key' => {` does not.
                    // Nor does one that a text starts with, as JSON does.
                    let object = || b[i + 1..].iter().take(64).find(|c| !c.is_ascii_whitespace()) == Some(&b'"');
                    f.block = c == b'{'
                        && (matches!(before, b')' | b'{' | b'}' | b';') || (before == 0 && !object()) || (before == b'>' && !last_literal));
                    f.annotation = match c {
                        b'[' => matches!(before, b'#' | b'{' | b'}' | b';' | b']' | 0) && !index,
                        b'(' => s[f.own.clone()].starts_with('@'),
                        _ => false,
                    };
                    // `.unwrap_or("x")`, `fetch("DB_PASSWORD") { "x" }`, and
                    // `{ return "x"; }` in either.
                    let owner = match c {
                        b'(' => last_name(&s[f.own.clone()]),
                        // The call before the block, or its name alone.
                        _ if f.block => last_name(&s[base.clone()]),
                        _ => last_name(clip(&s[word.start..word.end.max(word.start)])),
                    };
                    let after_word = c == b'(' || f.block || (before == b'a' && word.end + 1 >= i);
                    let otherwise = after_word && (gives_default(owner) || (c == b'{' && owner == "fetch"));
                    f.gives = (otherwise && outer.named != Named::No) || (c == b'{' && self.stack.last().is_some_and(|f| f.gives));
                    if f.gives && c == b'(' {
                        // Its argument is the value, not the name of one.
                        f.callee.looks_up = false;
                    }
                    f.mark = if index || f.callee.message {
                        Named::No
                    } else if f.gives {
                        f.callee
                            .mark
                            .max(outer.named)
                            .max(self.stack.last().map_or(Named::No, |f| if f.gives { f.mark } else { Named::No }))
                    } else if f.block {
                        Named::No
                    } else {
                        f.callee.mark.max(around)
                    };
                    // `variable "db_password" { default = "x" }`,
                    // `password: { default: "x" }`, `f("password", { default: "x" })`.
                    if c == b'{' {
                        let literal = last.clone().filter(|_| last_literal && matches!(before, b'"' | b'\''));
                        let own = literal.map_or(Named::No, |r| named_secret(last_name(clip(&s[r]))));
                        let inherited = self.stack.last().filter(|_| !f.block).map_or(Named::No, |f| match f.open {
                            b'(' | b'{' if !f.block => f.option.max(f.named),
                            _ => f.named,
                        });
                        f.option = own.max(inherited);
                    }
                    // `std::string secret{"..."}`.
                    if c == b'{' && i > 0 && word.end == i && matches!(b.get(i + 1), Some(b'"' | b'\'')) {
                        f.mark = f.mark.max(named_secret(clip(&s[word.clone()])));
                    }
                    // `PASSWORD_HASHERS = ["..."]`.
                    if c == b'[' && !index {
                        let (about, of_hash) = self.stack.last().map_or((false, false), |f| (f.about && f.of_hash, f.of_hash));
                        (f.about, f.of_hash) = (about, about && of_hash);
                    }
                    if c == b'{' {
                        // `String getPassword() {`, `fn password() -> &str {`,
                        // and what is in such a block: `if (x) { return "y"; }`.
                        let own = getter.take().filter(|g| is_result_type(&b[g.1..i]));
                        let last_counts = own.is_some_and(|g| b[g.1..i].windows(2).any(|w| w == b"->"));
                        // `Password { get { return "x"; } }` of C#.
                        let gap = &b[word.end.min(i)..i];
                        let after = before == b'a' && gap.len() <= 64 && gap.iter().all(u8::is_ascii_whitespace);
                        let property = self.stack.last().map_or(Named::No, |f| f.property);
                        let own = own.map(|g| g.0).or((after && property != Named::No && &s[word.clone()] == "get").then_some(property));
                        f.property = if after { named_region(clip(&s[word.clone()])) } else { Named::No };
                        let around = self.stack.last().map_or((Named::No, Named::No), |f| (f.returns, f.tail));
                        f.returns = own.unwrap_or(around.0);
                        f.tail = match own {
                            Some(n) if last_counts => n,
                            None if f.block => around.1,
                            _ => Named::No,
                        };
                        if f.tail != Named::No {
                            f.gives(f.tail, false);
                        }
                        let next = i + 1 + b[i + 1..].iter().take(64).take_while(|c| c.is_ascii_whitespace()).count();
                        if own.is_some() && f.tail == Named::No && literal_at(b, next).is_some() {
                            (f.named, f.one_literal) = (f.returns, true);
                        }
                    }
                    self.push(f);
                    i += 1;
                    name = i;
                    base = 0..0;
                    last = None;
                    last_literal = false;
                    typed = None;
                    before = c;
                    continue;
                }
                b')' | b']' | b'}' => {
                    let tail = last.clone().filter(|_| !last_literal);
                    let mut closed = self.pop(c, floor);
                    if let Some(f) = &mut closed {
                        self.closed(f);
                        let top = self.top();
                        if std::mem::take(&mut top.one_bracket) {
                            top.named = Named::No;
                        }
                    }
                    i += 1;
                    // `const [user, password] = ["a", "x"]`.
                    let names = closed.as_ref().filter(|f| c == b']' && !f.index || c == b')' && f.name.is_empty());
                    let eq = skip_spaces(b, i);
                    let assigned = b.get(eq) == Some(&b'=') && !matches!(b.get(eq + 1), Some(b'=' | b'>'));
                    if let Some(f) = names.filter(|_| assigned) {
                        let tail = tail.map_or("", |r| clip(&s[r]));
                        if f.listed == Named::Secret || (is_sure(tail) && named_secret(tail) == Named::Secret) {
                            self.top().listed = Named::Secret;
                        }
                    }
                    // `new SecretKey() {` opens the body of a class. A name can
                    // stand after any number of spaces: few of them are read.
                    let made = |f: &Frame| s[clip_at(s, f.name.start, 16)..f.name.start].trim_end().ends_with("new");
                    let own = match &closed {
                        Some(f) if c == b')' && !made(f) => {
                            let own = last_name(&s[f.own.clone()]);
                            // `val password: String get() = "x"` of Kotlin.
                            let of = if own == "get" { property_before(s, f.own.end) } else { own };
                            Some((named_getter(of), i)).filter(|g| g.0 != Named::No)
                        }
                        _ => None,
                    };
                    // `getPassword: function() {`, and what closes here can be
                    // part of the type of the result: `getPassword() (string, error) {`.
                    let function = || arrow.filter(|a| is_function(&b[a.1..i])).map(|a| (a.0, i));
                    getter = own.or_else(function).or_else(|| getter.filter(|g| starts_result_type(&b[g.1..i]).is_some()));
                    base = 0..0;
                    match closed {
                        Some(f) if c == b')' => base = f.name,
                        // `cfg["secret"] =`, `cfg[:secret] =`.
                        Some(f) if f.index && (last_literal || last.as_ref().is_some_and(|r| s[..r.start].ends_with("[:"))) => {}
                        _ => last = None,
                    }
                    if c != b']' {
                        last = None;
                    }
                    name = i;
                    before = c;
                    continue;
                }
                b';' => {
                    // No call goes on after it: a bracket was misread.
                    if floor == 0 {
                        while self.stack.len() > 1 && self.stack.last().is_some_and(|f| f.open != b'{') {
                            self.truncate(self.stack.len() - 1);
                        }
                    }
                    let f = self.top();
                    f.gives(f.tail, false);
                    (f.next, f.listed, f.conditions) = (Named::No, Named::No, 0);
                    (f.read, f.default, f.keyed, f.of_default) = (Known::default(), Known::default(), false, false);
                    if f.open == 0 {
                        f.option = Named::No;
                    }
                    self.annotated.clear();
                    (last, last_literal, typed, compared) = (None, false, None, None);
                }
                b',' => {
                    let named = last.clone().filter(|_| !last_literal).map_or(Named::No, |r| named_secret(clip(&s[r])));
                    let own = last.clone().filter(|_| !last_literal).map_or("", |r| clip(&s[r]));
                    let secret = named == Named::Secret;
                    let (constant, sure) = (secret && is_secret_constant(own), secret && is_sure(own));
                    let of_hash = says_hash(own);
                    let f = self.top();
                    Self::end_of_argument(f);
                    f.arguments += 1;
                    f.sure = false;
                    if f.first && secret && f.callee.writes {
                        f.mark = Named::Secret;
                    }
                    // `sign(key, "a message")` has its key already.
                    if f.first && f.read.named == Named::No {
                        f.mark = f.mark.max(f.callee.later);
                    }
                    f.first = false;
                    f.conditions = 0;
                    if f.one_argument {
                        (f.named, f.one_argument) = (Named::No, false);
                    }
                    if f.next != Named::No {
                        (f.named, f.one_argument, f.next) = (f.next, true, Named::No);
                    }
                    if f.callee.password_at == f.arguments {
                        (f.named, f.one_argument) = (Named::Secret, true);
                    }
                    let list = match f.open {
                        // `[user, password] = `, but not `[token, setToken] = `.
                        b'[' => sure,
                        b'(' => sure && f.name.is_empty(),
                        _ => true,
                    };
                    if named == Named::Secret && list {
                        f.listed = named;
                    } else if named == Named::Secret && (f.callee.compares && !f.is_message() || constant) {
                        (f.named, f.one_argument) = (named, true);
                        // `assert_eq!(password_hash, "md5")`.
                        (f.about, f.of_hash) = (of_hash, of_hash);
                    } else if named == Named::Key && name_words(own).len() > 1 && last_name(&s[f.own.clone()]).contains("cpy") {
                        // `memcpy(aes_key, "x", 16)`.
                        (f.named, f.one_argument) = (named, true);
                    }
                    f.about = f.of_hash && (f.open == b'[' || f.one_argument && f.named == Named::Secret);
                    // `cmp.Or(os.Getenv("DB_PASSWORD"), "x")`.
                    let keeps = f.open == b'(' && f.read.named != Named::No && takes_default(last_name(&s[f.own.clone()]));
                    f.default = if keeps { f.default.max(f.read) } else { Known::default() };
                    (f.read, f.keyed, f.of_default) = (Known::default(), false, false);
                    (last, last_literal, compared) = (None, false, None);
                }
                // `process.env.DB_PASSWORD || "x"`, but `password ||= "x"` is an
                // assignment.
                b'|' if b.get(i + 1) == Some(&b'|') => {
                    if b.get(i + 2) != Some(&b'=') {
                        self.or_else(floor == 0);
                        (last, last_literal) = (None, false);
                    }
                    i += 2;
                    name = i;
                    before = c;
                    continue;
                }
                b'?' => {
                    // `a?.b`, `a ?? b`, `a ?: b` and the type `name?: T` are no
                    // choice.
                    if matches!(b.get(i + 1), Some(b'.' | b'?' | b':')) {
                        let of_type = b[i + 1] == b':' && i > 0 && b[i - 1] != b' ';
                        if !of_type && b[i + 1] != b'.' && b.get(i + 2) != Some(&b'=') {
                            self.or_else(floor == 0);
                        }
                        i += 1 + usize::from(!of_type);
                        name = i;
                        continue;
                    }
                    // `f()?;` of Rust is none either.
                    if !matches!(b.get(i + 1), Some(b';' | b')' | b',' | b'>' | b'=')) {
                        self.top().conditions += 1;
                        self.or_else(false);
                    }
                }
                b'<' => {
                    // `Hmac::<Sha1>::new(`, `<Hmac<Md5>>::new(`: what is in it
                    // is part of the name.
                    if let Some(len) = generic(&b[i..]).filter(|&len| i > name || b[i + len..].starts_with(b"::")) {
                        i += len;
                        before = b'a';
                        continue;
                    }
                }
                b'-' if last_literal && before != b'`' && is_pair(b, i, self.top().open) => {
                    self.pair(last.take());
                    last_literal = false;
                    i += 2;
                    name = i;
                    before = b'>';
                    continue;
                }
                b'-' if i > name && b.get(i + 1) == Some(&b'>') => {
                    i += 2;
                    continue;
                }
                b':' if b.get(i + 1) == Some(&b':') => {
                    i += 2;
                    continue;
                }
                b'.' => {
                    i += 1;
                    before = c;
                    continue;
                }
                // `format!(` of Rust.
                b'!' if before == b'a' && matches!(b.get(i + 1), Some(b'(' | b'[' | b'{')) => {
                    i += 1;
                    continue;
                }
                b'=' | b':' | b'!' | b'~' => {
                    let op = b[i..].iter().take(4).take_while(|&&c| matches!(c, b'=' | b':' | b'>' | b'!' | b'~')).count();
                    // `const getPassword = () => "x"`, `fun getPassword() = "x"`,
                    // `string GetPassword() => "x"`, `string Password => "x"`.
                    if matches!(&b[i..i + op], b"=" | b"=>" | b":") {
                        let of = last.clone().filter(|_| !last_literal).map_or("", |r| clip(&s[r]));
                        let after = &b[i + op..];
                        let next = i + op + after.iter().take(64).take_while(|c| c.is_ascii_whitespace()).count();
                        let body = matches!(b.get(next), Some(b'{')) && op == 2;
                        let of_type = || {
                            let before = &s[..last.as_ref().map_or(0, |r| r.start)];
                            ["string ", "String ", "string? ", "byte[] "].iter().any(|t| before.ends_with(t))
                        };
                        let own = getter.filter(|g| is_result_type(&b[g.1..i])).map(|g| g.0);
                        let gives = match &b[i..i + op] {
                            b"=>" if of == "get" && self.top().property != Named::No => Some(self.top().property),
                            b"=>" if of_type() => Some(named_region(of)),
                            b"=>" => own.or_else(|| arrow.take().filter(|a| is_parameters(&b[a.1..i])).map(|a| a.0)),
                            b"=" => own,
                            _ => None,
                        };
                        if let Some(n) = gives.filter(|n| *n != Named::No) {
                            if body {
                                getter = Some((n, next));
                            } else {
                                typed = Some((i, n));
                            }
                        }
                        let function = [&b"("[..], b"async", b"function", b"func"].iter().any(|w| b[next..].starts_with(w));
                        // `x => ...`.
                        let one = || {
                            let len =
                                after.iter().take(64).take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$' | b' ')).count();
                            after[len..].starts_with(b"=>")
                        };
                        if op == 1 && (function || one()) {
                            arrow = Some((named_getter(of), i + 1)).filter(|a| a.0 != Named::No);
                        }
                    }
                    self.operator(i, &b[i..i + op], last.take(), last_literal, typed);
                    // `"x" == params[:password]`.
                    if !matches!(&b[i..i + op], b"==" | b"===" | b"!=" | b"!==") && before != b'[' {
                        compared = None;
                    }
                    // The type of `=>` needs to know what stood before it.
                    if &b[i..i + op] != b"=>" {
                        last_literal = false;
                    }
                    i += op;
                    name = i;
                    before = b[i - 1];
                    continue;
                }
                c if c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$' | b'@') || c >= 0x80 => {
                    // `"password" to "x"` of Kotlin.
                    if last_literal && before != b'`' && c == b't' && is_pair(b, i, self.top().open) {
                        self.pair(last.take());
                        last_literal = false;
                        (i, name, before) = (i + 2, i + 2, b' ');
                        continue;
                    }
                    let start = i;
                    let of_word = |i: usize| {
                        b[i].is_ascii_alphanumeric()
                            || matches!(b[i], b'_' | b'$')
                            || b[i] >= 0x80
                            || (b[i] == b'-' && b.get(i + 1).is_some_and(u8::is_ascii_alphanumeric))
                    };
                    i += 1;
                    while i < b.len() && of_word(i) {
                        i += 1;
                    }
                    // `fn read_key() {`: a definition reads nothing.
                    let defines =
                        ["fn", "def", "func", "function", "class", "struct", "enum", "trait", "interface", "use", "import", "mod"]
                            .contains(&&s[word.clone()])
                            && word.end + 1 == start;
                    // `a key or certificate in which ...`: a sentence.
                    let sentence = word.end > word.start
                        && word.end + 1 == start
                        && b[word.end] == b' '
                        && !["or", "OR", "not", "new", "await", "default", "else", "lambda", "if", "return"].contains(&&s[word.clone()])
                        && !["or", "OR", "if", "else", "do", "and", "unless", "in", "is", "as"].contains(&&s[start..i]);
                    if sentence {
                        let f = self.top();
                        if f.by_word {
                            (f.default, f.by_word) = (Known::default(), false);
                        }
                    }
                    word = start..i;
                    last = Some(start..i);
                    last_literal = false;
                    let member = before == b'.' || (start > 1 && b[start - 1] == b':');
                    let closed = before == b')';
                    before = b'a';
                    let text = &s[start..i];
                    match text {
                        "or" | "OR" | "default" | "else" => {
                            self.or_else(text != "else" && floor == 0);
                            self.top().by_word = true;
                        }
                        // `fetch("DB_PASSWORD") do "x" end`.
                        "do" if closed && last_name(&s[base.clone()]) == "fetch" => self.or_else(true),
                        "raise" | "throw" | "die" | "abort" | "return" | "echo" | "puts" | "print" | "fail" | "warn" | "exit" => {
                            let f = self.top();
                            f.default = Known::default();
                            // As the right side of `password =`.
                            if text == "return" && f.returns != Named::No {
                                f.gives(f.returns, false);
                            }
                        }
                        "in" if matches!(b.get(skip_spaces(b, i)), Some(b'(' | b'[' | b'{')) && is_asked(s, start) => {
                            let f = self.top();
                            f.gives(Named::Secret, false);
                            f.one_bracket = true;
                        }
                        _ => {}
                    }
                    if text.len() <= 128 {
                        let named = named_region(text);
                        if named != Named::No {
                            for r in std::mem::take(&mut self.annotated) {
                                self.mask(r);
                            }
                            let f = self.top();
                            f.read = if defines { f.read } else { f.read.max(Known::of(named)) };
                            f.sure |= is_sure(text);
                        } else if member
                            && name_words(text).last().is_some_and(|w| ABOUT_WORDS.contains(&w.as_str()))
                            && !["getBytes", "GetBytes", "as_bytes", "to_bytes", "into_bytes"].contains(&text)
                        {
                            // `password.length || "x"`.
                            self.top().read = Known::default();
                        }
                        // A name with a hyphen has no type: `key token-signing: kty = "EC"`.
                        if named != Named::No && !text.contains('-') && matches!(b.get(i), Some(b' ' | b'[' | b':' | b'?' | b'!')) {
                            typed = after_type(b, i).map(|eq| (eq, named));
                            // What is in the brackets of a type ends nothing:
                            // `PASSWORD: [u8; 10] = `.
                            // Nor does the size of an array of C: `password[] = {"x"}`,
                            // which is no object: `passwords[i] = { type: "x" }`.
                            let array = |eq: usize| {
                                let near = |at: usize| at + b[at..].iter().take(64).take_while(|c| c.is_ascii_whitespace()).count();
                                let open = near(eq + 1);
                                let first = near((open + 1).min(b.len()));
                                let object = b.get(first).is_some_and(|c| c.is_ascii_alphabetic() || matches!(c, b'.' | b'_'));
                                b[i..eq].contains(&b'[') && b.get(open) == Some(&b'{') && (!object || literal_at(b, first).is_some())
                            };
                            if let Some((eq, _)) = typed.filter(|t| b[i..t.0].iter().any(|c| matches!(c, b';' | b',' | b'(')) || array(t.0))
                            {
                                (i, name) = (eq, eq);
                                continue;
                            }
                        }
                        // `"..." == password`.
                        if named == Named::Secret {
                            if let Some(r) = compared.take().filter(|r| is_comparison(&b[r.end..start])) {
                                self.mask(r);
                            }
                        }
                    }
                    continue;
                }
                _ => {}
            }
            if !c.is_ascii_whitespace() {
                before = c;
            }
            i += 1;
            name = i;
            base = 0..0;
        }
        // The text can end in a call.
        for mut f in std::mem::take(&mut self.stack) {
            Self::end_of_argument(&mut f);
            if f.compared {
                f.held.into_iter().for_each(|r| self.mask(r));
            }
        }
    }

    /// At the start of a line, after one that ends with `last`: is the
    /// statement over?
    fn end_of_line(&mut self, at: usize, last: u8, word: &str) {
        let b = self.s.as_bytes();
        let given = self.top().given;
        let next = b.get(skip_spaces(b, at)).copied().unwrap_or(b'\n');
        let goes_on = matches!(last, b'=' | b'(' | b'+' | b'\\' | b',' | b'|' | b'&' | b'?' | b'.' | b'[' | b'{' | b'<')
            || matches!(next, b'+' | b'.' | b'|' | b'&' | b'?' | b'"' | b'\'' | b'`')
            || (last == b':' && next == b'-')
            // An empty line between a name and its literal.
            || (next == b'\n' && (last == b'=' || last == b':' && self.top().open != 0))
            || (last == b'>' && given && self.s[clip_at(self.s, at, 64)..at].trim_end().ends_with("=>"))
            || matches!(word, "or" | "and" | "if" | "else" | "unless" | "do")
            || ["or ", "do "].iter().any(|w| self.s[skip_spaces(b, at)..].starts_with(w));
        let line = self.line;
        let f = self.top();
        if f.open != b'(' && f.open != b'[' && !goes_on {
            f.gives(f.tail, false);
            (f.listed, f.next) = (Named::No, Named::No);
            (f.read, f.default, f.keyed, f.of_default) = (Known::default(), Known::default(), false, false);
            if f.open == 0 {
                f.option = Named::No;
            }
        }
        // A definition at the margin is in no call, and no call is this long.
        let margin = ["def ", "class ", "func ", "fn ", "pub ", "public ", "import ", "from ", "function ", "export ", "package "];
        let long = self.stack.iter().skip(1).find(|f| f.mark != Named::No).is_some_and(|f| line - f.line > MAX_CALL_LINES);
        if self.stack.len() > 1 && (long || margin.iter().any(|m| self.s[at..].starts_with(m))) {
            self.truncate(1);
        }
    }

    fn mask(&mut self, r: Range<usize>) {
        // A PEM header says what the literal is and holds nothing of it.
        let start = r.start + pem_header(&self.s[r.clone()]);
        let text = &self.s[start..r.end];
        // `key: ", "` is a separator.
        if text.len() >= 8 || text.contains(char::is_alphanumeric) {
            self.spans.push(start..r.end);
        }
    }

    /// The literal at `r` names what comes after it, up to the next comma.
    fn pair(&mut self, r: Option<Range<usize>>) {
        let named = r.map_or(Named::No, |r| named_region(last_name(clip(&self.s[r]))));
        if named != Named::No {
            let f = self.top();
            (f.named, f.one_argument, f.one_literal, f.next) = (named, true, false, Named::No);
        }
    }

    /// A name (or a literal in its place) before the operator at `at`.
    fn operator(&mut self, at: usize, op: &[u8], last: Option<Range<usize>>, literal: bool, typed: Option<(usize, Named)>) {
        let s = self.s;
        // Nothing but a quote, a bracket or a `?` stands between the two.
        let next = |r: &Range<usize>| {
            // `password += "x"`, `password ||= "x"`.
            let end =
                r.end.max(at - s.as_bytes()[..at].iter().rev().take(2).take_while(|c| matches!(c, b'+' | b'|' | b'?' | b'.')).count());
            r.end <= at && s.as_bytes()[r.end..end].iter().all(|c| matches!(c, b' ' | b'\t' | b'"' | b'\'' | b'`' | b']' | b'?' | b'#'))
        };
        let last = last.filter(next);
        // `Kind::Password => "..."` and `PrivateKey => ...` are arms of a match,
        // `:password => "..."` and `'password' => "..."` are values.
        let arm = op == b"=>" && !literal && last.as_ref().is_some_and(|r| !s[..r.start].ends_with(':') || s[..r.start].ends_with("::"));
        let name = last.filter(|_| !arm).map_or("", |r| clip(&s[r]));
        let f = self.top();
        if matches!(op, b"!" | b"~") {
            return;
        }
        if op == b":" && f.conditions > 0 {
            f.conditions -= 1;
            return;
        }
        let name = name.trim();
        let of_name = |c: char| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '@' | '$');
        let name = if literal && !name.chars().all(of_name) { "" } else { name };
        let mut named = match typed {
            Some((eq, n)) if eq == at => n,
            _ => named_region(name),
        };
        f.weak = name.eq_ignore_ascii_case("key");
        // `password: str = "..."` keeps what the name said.
        if op != b":" {
            named = named.max(std::mem::take(&mut f.listed));
        }
        // What stands before an operator is not what is read after it.
        let read = std::mem::take(&mut f.read);
        f.default = Known::default();
        let compares = op.len() > 1 && op.ends_with(b"=") && op != b":=";
        // `r.FormValue("password") == "x"`.
        let asked = s.as_bytes()[..at].iter().rev().take(8).find(|c| **c != b' ').is_some_and(|c| *c == b')');
        if compares && named == Named::No && asked && f.asked == Named::Secret {
            named = Named::Secret;
        }
        if compares && named == Named::No {
            // `f.kind == "..."`: what it is compared with is no key either.
            f.other = true;
            return;
        }
        (f.named, f.one_literal, f.one_argument, f.one_bracket, f.next) = (named, compares, false, false, Named::No);
        f.given = op == b"=>" && typed.is_some_and(|t| t.0 == at && t.1 != Named::No);
        f.conditions = 0;
        f.direct = if named != Named::No && op == b":" && f.open == 0 { at + 1 } else { 0 };
        f.of_name = matches!(name.to_ascii_lowercase().as_str(), "key" | "name" | "id" | "variable");
        let words = name_words(name);
        // `<add key="Password" value="..."/>`, `{"name": "PASSWORD", "value": "..."}`.
        if name.eq_ignore_ascii_case("value") {
            f.named = f.named.max(std::mem::take(&mut f.value));
        }
        f.of_default = false;
        if is_default_name(name) {
            f.named = f.named.max(f.option).max(if f.open == b'(' { read.named } else { Named::No });
            f.of_default = f.named == Named::No;
        }
        // `env = "DB_PASSWORD"` names a setting, `help = "the password"` does not.
        let names = [
            "key", "name", "names", "id", "env", "envvar", "envname", "dest", "long", "variable", "field", "property", "flag", "flags",
            "title",
        ];
        f.keyed = !names.contains(&name.replace(['_', '-', ':'], "").to_ascii_lowercase().as_str());
        f.of_hash = words.last().is_some_and(|w| HASH_WORDS.contains(&w.as_str()));
        f.about = f.of_hash;
        f.about |= words.last().is_some_and(|w| {
            matches!(
                w.as_str(),
                "algorithm"
                    | "algorithms"
                    | "alg"
                    | "algo"
                    | "hash"
                    | "digest"
                    | "curve"
                    | "cipher"
                    | "mode"
                    | "padding"
                    | "encoding"
                    | "format"
                    | "type"
                    | "name"
                    | "provider"
            )
        });
    }

    /// The tag of a field in Go: `` Password string `env:"X" default:"x"` ``.
    fn tag(&mut self, l: &Literal) {
        let text = &self.s[l.content.clone()];
        let mut named = self.stack.last().map_or(Named::No, |f| f.read.named);
        let mut values = Vec::new();
        let mut at = 0;
        while let Some(open) = text[at..].find(":\"").map(|i| i + at) {
            let start = open + 2;
            let end = literal_end(text.as_bytes(), open + 1);
            let key = last_name(clip(&text[..open]));
            let value = &text[start.min(end)..end];
            if is_default_name(key) || key.to_ascii_lowercase().ends_with("default") {
                values.push(l.content.start + start.min(end)..l.content.start + end);
            } else {
                named = named.max(named_secret(last_name(clip(value))));
            }
            at = (end + 1).min(text.len());
        }
        if named != Named::No {
            values.into_iter().for_each(|r| self.mask(r));
        }
    }

    fn literal(&mut self, l: &Literal) {
        let s = self.s;
        let b = s.as_bytes();
        // The backslash of a quote that `escaped_quotes` read is a space here.
        let text = s[l.content.clone()].trim_end();
        let fixed = if interpolation(s, l).is_some() { Cow::Owned(without_braces(text)) } else { Cow::Borrowed(text) };
        // `lines` says that a literal of this kind may have more than one line.
        if l.closed && text.len() <= MAX_READ && !(l.lines && is_code(text)) && is_random_literal(fixed.trim()) {
            self.spans.push(l.content.clone());
        }
        let after = skip_spaces(b, l.end);
        let rest = &b[after.min(b.len())..];
        if matches!(text, "HS256" | "HS384" | "HS512") {
            self.of_token();
        }
        let f = self.top();
        let property = rest.starts_with(b"=>")
            || (rest.first() == Some(&b':') && rest.get(1) != Some(&b':') && f.conditions == 0)
            // `"password" to "x"`, `"password" -> "x"`.
            || (is_pair(b, after, f.open) && b[l.end - 1] != b'`');
        if f.index {
            f.option = f.option.max(named_secret(last_name(text)));
            f.sure |= is_sure(text);
        }
        if property || f.index {
            return;
        }
        // `password is None or "des" in x`: that is no default.
        let compared = ["in ", "not in ", "==", "!=", "is "].iter().any(|w| rest.starts_with(w.as_bytes()));
        // In backticks after a word is the word of a sentence.
        let quoted = b.get(l.content.start.wrapping_sub(1)) == Some(&b'`') && f.by_word;
        let default = if compared || quoted { Known::default() } else { f.default };
        let held = l.closed && !text.is_empty() && !(is_algorithm_text(text) && !is_plain_text(text));
        if held {
            self.hold(&l.content);
        }
        let f = self.top();
        let next_name = rest.iter().take(8).position(u8::is_ascii_alphabetic).map_or(&rest[..0], |i| &rest[i..]);
        if std::mem::take(&mut f.other) {
            return;
        }
        if f.of_name && next_name.len() > 5 && next_name[..5].eq_ignore_ascii_case(b"value") {
            f.value = if is_sure(text) || name_words(last_name(text)).len() > 1 { named_secret(last_name(text)) } else { Named::No };
            if f.value != Named::No {
                return;
            }
        }
        if f.direct > 0 {
            let ticks = b[l.end - 1] == b'`';
            let between = b[f.direct..l.content.start].iter().filter(|c| c.is_ascii_alphanumeric()).count();
            if (ticks && between > 0) || (f.named == Named::Key && between > 2) {
                f.named = Named::No;
            }
            // `key: "a"` in a sentence with more words in backticks.
            f.one_literal |= ticks;
            f.direct = 0;
        }
        let mark = f.mark.max(f.named).max(default.named);
        let direct = f.named.max(if default.itself { default.named } else { Named::No });
        // Ordinary words that name algorithms too can be a password: of a call
        // that takes a key they stay alone (`"raw"`, `"serpent"`) or as a list.
        let plain = is_plain_text(text);
        let phrase = plain && text.contains(['-', '_', ' ', '.']);
        // As may be what a name is compared with: `if key == "default"`.
        let kept = (f.first && f.callee.selects) || (direct == Named::Key && f.one_literal && !phrase);
        // The usages of a key: `["sign", "verify"]`.
        let kept = kept || (f.open == b'[' && direct == Named::No && matches!(text, "sign" | "verify"));
        let shown = is_algorithm_text(text) && !(plain && !kept && (f.algorithm || phrase || direct != Named::No || mark == Named::Secret));
        let names_algorithm = is_algorithm_text(text) && !plain;
        let first = f.first;
        if f.one_literal {
            (f.named, f.one_literal) = (Named::No, false);
        }
        f.algorithm |= shown;
        // `put("password", "...")`, `["--password", "..."]`: a value follows.
        let flag = text.starts_with('-');
        let call = f.open == b'(' && !f.name.is_empty();
        // The name of a setting or of an option, for `default="x"`.
        let words = if flag { text.split([' ', '=', ',']).rfind(|w| w.starts_with("--")).unwrap_or(text) } else { text };
        if !f.keyed && !f.block && f.open != 0 && words.len() <= 64 && !words.contains(char::is_whitespace) && !words.contains('/') {
            f.option = f.option.max(named_secret(last_name(words.trim_start_matches('-'))));
            f.sure |= is_sure(words);
            // `.option("--password <text>", "what it is", "x")`.
            if words.len() < text.len() && call {
                f.mark = f.mark.max(f.option);
            }
        }
        if f.of_default && f.option == Named::No && l.closed && f.defaults.len() < MAX_DEFAULTS {
            f.defaults.push(l.content.clone());
        }
        if rest.first() == Some(&b',') && (flag || call) && text.len() > 2 && text.len() <= 64 && !text.contains(char::is_whitespace) {
            let sets = ["set", "put", "add", "append", "insert", "define", "option", "attr", "param", "env", "header", "with"];
            let own = last_name(clip(&s[f.own.clone()]));
            let base = last_name(clip(&s[f.name.clone()]));
            let setter = flag || [own, base].iter().any(|n| sets.iter().any(|w| n.to_ascii_lowercase().starts_with(w)));
            let name = if text.contains('/') { "" } else { last_name(text) };
            f.next = Some(if flag { named_secret(text.trim_start_matches('-')) } else { named_secret(name) })
                .filter(|n| setter || (*n == Named::Secret && is_sure(name)) || is_setting_call(own))
                .unwrap_or_default();
        } else if first
            && !call
            && f.open != 0
            && is_sure(text)
            && named_secret(last_name(text)) == Named::Secret
            && is_paired(s, text, l.end)
        {
            // `{ "password", "x" }`, `("password", "x")`.
            f.next = Named::Secret;
            f.of_hash = says_hash(last_name(text));
        } else if rest.first() == Some(&b',') && call && text.len() == 1 && f.one_argument {
            // `StringP("password", "p", "x", ...)`: the short name.
            f.next = f.named;
        }
        let chars = rest.starts_with(b".toCharArray(");
        if mark == Named::No && !(chars && call && !shown) {
            return;
        }
        if f.weak_call && !first && f.callee.mark == Named::No && f.named == Named::No {
            return;
        }
        if text.is_empty() {
            return;
        }
        // `password_hash = "md5"` names how, `PASSWORD_HASHERS = ["..."]` too.
        if f.about && f.of_hash && (names_algorithm || f.open == b'[' && is_plain_name(text) && has_algorithm(text)) {
            return;
        }
        let secret = direct == Named::Secret;
        if !secret {
            let named = f.callee.looks_up || (f.next != Named::No && f.callee.mark == Named::No);
            if first && f.callee.selects && is_xml_name(text) {
                return;
            }
            if is_plain_name(text) && (f.callee.names || (first && (f.callee.selects || named)) || (f.about && f.mark != Named::Secret)) {
                return;
            }
            let weak = f.weak || f.weak_call;
            if is_template(text) || (weak && text.contains('{') && text.contains('}') && !is_random_literal(text)) {
                return;
            }
            // One letter after the other is no name.
            let letters = text.len() == 1 && f.open != b'(' && f.open != 0;
            if (shown && !letters) || (f.mark == Named::Key && text.len() < 4 && direct == Named::No) || is_key_path(text) {
                return;
            }
        } else if (first && f.callee.looks_up && is_plain_name(text)) || (text.contains("${") && is_template(text)) {
            return;
        }
        self.mask(l.content.clone());
    }
}

/// Whether what stands at `at`, after a literal in a bracket `open`, joins it
/// to its value: `mapOf("a" to "b")` of Kotlin, `Map("a" -> "b")` of Scala.
fn is_pair(b: &[u8], at: usize, open: u8) -> bool {
    let rest = &b[at.min(b.len())..];
    if !rest.starts_with(b"to ") && !(rest.starts_with(b"->") && open == b'(') {
        return false;
    }
    // A literal, or a call that makes the value of one. In a sentence there
    // is another word: `"origin" -> the address of the origin`.
    let value = skip_spaces(b, at + 2);
    let name = b[value..].iter().take(64).take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.')).count();
    literal_at(b, value).is_some() || (open == b'(' && name > 0 && b.get(value + name) == Some(&b'('))
}

/// Whether the literal `name`, which ends before `at`, is the first of two in a bracket,
/// and the second one can be its value: no name, and no type.
fn is_paired(s: &str, name: &str, at: usize) -> bool {
    let b = s.as_bytes();
    // `["/etc/passwd", "/dev/null"]` is a list of files.
    if b.get(skip_spaces(b, at)) != Some(&b',') || name.contains('/') {
        return false;
    }
    let Some(value) = next_argument(s, at) else { return false };
    let near = b[value.end + 1..].iter().take(16).any(|c| !c.is_ascii_whitespace());
    let after = skip_gap(b, value.end + 1);
    let text = &s[value];
    let last = match b.get(after).filter(|_| near) {
        Some(b')' | b']' | b'}') => true,
        // `{"password", "x", EVP_md5()}`: what is not a list of literals.
        Some(b',') => {
            let next = skip_gap(b, after + 1);
            let name = b[next..].iter().take(64).take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b':')).count();
            name > 0 && b.get(next + name) == Some(&b'(') && !(is_algorithm_text(text) && !is_plain_text(text))
        }
        _ => false,
    };
    let of_code = is_type_word(text) && text.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.'));
    last && named_secret(text) == Named::No && !of_code
}

/// Whether the word `in` at `at` asks if a secret is one of a list:
/// `password in ("x",)`, but not `for password in`.
fn is_asked(s: &str, at: usize) -> bool {
    let b = s.as_bytes();
    let mut name = word_before(b, at);
    if &s[name.clone()] == "not" {
        name = word_before(b, name.start);
    }
    let own = last_name(&s[name.clone()]);
    is_sure(own) && named_secret(own) == Named::Secret && !["for", "each", "foreach"].contains(&last_name(&s[word_before(b, name.start)]))
}

/// Whether `text`, from the quotation mark that ends a literal up to a name,
/// compares the two: `"x" == password`, `'x' === req.body.password`.
fn is_comparison(text: &[u8]) -> bool {
    if text.len() > 128 {
        return false;
    }
    let text = text.trim_ascii_start();
    let quotes = text.iter().take_while(|c| matches!(c, b'"' | b'\'' | b'`')).count();
    let text = text[quotes..].trim_ascii_start();
    let op = text.iter().take_while(|c| matches!(c, b'=' | b'!')).count();
    let of_member = |c: &u8| {
        c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$' | b'.' | b'?' | b'[' | b']' | b'\'' | b'"' | b'-' | b'>' | b':' | b'&' | b'@')
    };
    (1..=3).contains(&op) && text[..op].contains(&b'=') && text[op..].trim_ascii_start().iter().all(of_member)
}

/// Whether a literal is what `callee` is a method of. `gap` is the text from
/// the literal's last quotation mark up to the callee.
fn is_receiver(gap: &[u8], callee: &str) -> bool {
    let quotes = gap.iter().take_while(|c| matches!(c, b'"' | b'\'' | b'`')).count();
    // `"x".getBytes().equals(`.
    let call = |c: &u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'(' | b')');
    let converted = &gap[quotes..];
    callee.starts_with('.')
        && quotes > 0
        && converted.len() <= 64
        && converted.first().is_none_or(|c| *c == b'.')
        && converted.iter().all(call)
}

/// Whether `text`, between the parameters of a function and its body, is a
/// type or nothing: `: string `, ` -> &str `, ` throws E, F `, and with brackets
/// ` (string, error) `, ` -> Result<String, E> `.
fn is_result_type(text: &[u8]) -> bool {
    starts_result_type(text) == Some(true)
}

/// [`is_result_type`] for the text up to a bracket that closes in it: whether it
/// can be the start of such a type, and whether it is a whole one.
fn starts_result_type(text: &[u8]) -> Option<bool> {
    if text.len() > 96 {
        return None;
    }
    let of_type = |c: u8| {
        c.is_ascii_alphanumeric()
            || c.is_ascii_whitespace()
            || matches!(c, b'_' | b':' | b'-' | b'>' | b'<' | b'&' | b'*' | b'?' | b'[' | b']' | b'.' | b'\'' | b'|' | b'!')
    };
    let text = text.trim_ascii_end();
    let (mut depth, mut before, mut listed) = (0usize, 0u8, false);
    for &c in text {
        match c {
            b'(' => {
                // `getPassword().isEmpty()` goes on with a call.
                if before.is_ascii_alphanumeric() || matches!(before, b'_' | b')' | b']') {
                    return None;
                }
                (depth, listed) = (depth + 1, true);
            }
            b'[' | b'<' => depth += 1,
            // One that nothing opened is that of what is around: `if (getPassword()) {`.
            b')' if depth == 0 => return None,
            b')' | b']' => depth = depth.saturating_sub(1),
            b'>' if !matches!(before, b'-' | b'=') => depth = depth.saturating_sub(1),
            b',' if depth > 0 || text.trim_ascii_start().starts_with(b"throws") => listed = true,
            // The brace can stand alone on the next line; `getPassword()` and
            // then `if ready {` are two statements.
            b'\n' if depth == 0 => return None,
            c if of_type(c) => {}
            _ => return None,
        }
        before = if c.is_ascii_whitespace() { before } else { c };
    }
    let asks = listed && text.windows(2).any(|w| matches!(w, b"&&" | b"||"));
    (!asks).then_some(!listed || depth == 0)
}

/// Whether `text` is a function without its body: `async function f(a, b)`.
fn is_function(text: &[u8]) -> bool {
    if text.len() > 96 {
        return false;
    }
    let text = text.trim_ascii_start();
    let text = text.strip_prefix(b"async").unwrap_or(text).trim_ascii_start();
    text.starts_with(b"func") && !text.iter().any(|c| matches!(c, b';' | b'{' | b'}' | b'='))
}

/// Whether `text` is only the parameters of a function: `(a, b): string `,
/// `x `, `({ a } = {}) `.
fn is_parameters(text: &[u8]) -> bool {
    let text = text.trim_ascii();
    let text = text.strip_prefix(b"async").unwrap_or(text).trim_ascii_start();
    if !text.is_empty() && text.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$')) {
        return true;
    }
    let mut depth = 0i32;
    let only = text.iter().all(|c| {
        depth += i32::from(*c == b'(') - i32::from(*c == b')');
        *c != b';' && (depth > 0 || !matches!(c, b'{' | b'}' | b'='))
    });
    text.len() <= 96 && text.starts_with(b"(") && only
}

/// The position of the `=` after the accessors of a property of C# that open
/// at `at`: `{ get; private set; } = `.
fn accessors(b: &[u8], at: usize) -> Option<usize> {
    let len = b[at + 1..].iter().take(160).position(|c| *c == b'}')?;
    let words = ["get", "set", "init", "private", "protected", "internal", "public", "readonly"];
    let inside = &b[at + 1..at + 1 + len];
    let mut found = inside.split(|c| c.is_ascii_whitespace() || *c == b';').filter(|w| !w.is_empty()).peekable();
    if found.peek().is_none() || !found.all(|w| words.iter().any(|k| k.as_bytes() == w)) || !inside.contains(&b';') {
        return None;
    }
    let after = at + len + 2;
    let eq = after + b[after..].iter().take(64).take_while(|c| c.is_ascii_whitespace()).count();
    (b.get(eq) == Some(&b'=') && !matches!(b.get(eq + 1), Some(b'=' | b'>'))).then_some(eq)
}

/// The position of the `=` or `:` after the comment that opens at `at`.
fn operator_after_comment(b: &[u8], at: usize) -> Option<usize> {
    let near = b[at + 2..].iter().take(256).take_while(|c| **c != b'\n').count();
    let len = b[at + 2..at + 2 + near].windows(2).position(|w| w == b"*/")?;
    let eq = skip_spaces(b, at + 2 + len + 2);
    matches!(b.get(eq), Some(b'=' | b':')).then_some(eq)
}

/// Whether `text` in backticks or in three quotation marks is a call, as a
/// comment and generated code have it: `pbkdf2Sync(p,s,1,32,'md5')`.
fn is_code(text: &str) -> bool {
    let called = |(open, _): (usize, &str)| {
        let name = last_name(&text[..open]);
        name.len() >= 3 && text[..open].ends_with(name) && is_words(name)
    };
    text.contains(')') && text.match_indices('(').take(4).any(called)
}

/// Whether one of the words of `text` names an algorithm and nothing else.
fn has_algorithm(text: &str) -> bool {
    name_words(text).iter().any(|w| w.len() > 1 && ALGORITHM_WORDS.contains(w.as_str()) && !ORDINARY_WORDS.contains(w.as_str()))
}

/// Whether `text` is a name of XML Encryption or XML Signature.
fn is_xml_name(text: &str) -> bool {
    text.strip_prefix("http://www.w3.org/").is_some_and(|rest| {
        rest.len() <= 64
            && rest.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b':' | b'/' | b'+' | b'-' | b'#'))
            && !is_random(rest)
    })
}

/// Where the first expression in a one-line literal starts: `f"{...}"`,
/// `$"{...}"`, `` `${...}` ``, `"#{...}"`.
fn interpolation(s: &str, l: &Literal) -> Option<usize> {
    let content = &s[l.content.clone()];
    let open = content.find('{')?;
    let quote = s.as_bytes()[l.end - 1];
    let prefix = s[..l.content.start].trim_end_matches(char::from(quote));
    let marked = quote == b'`' || content[..open].ends_with(['#', '$']) || prefix.ends_with(['f', 'F', '$', '@']);
    (marked && l.closed && content[open..].contains('}')).then_some(l.content.start + open)
}

/// `text` without its `{...}`.
fn without_braces(text: &str) -> String {
    let mut depth = 0usize;
    let kept = text.chars().filter(|c| {
        depth += usize::from(*c == '{');
        let keep = depth == 0;
        depth = depth.saturating_sub(usize::from(*c == '}'));
        keep
    });
    kept.collect()
}

/// The word before a literal at `at`, with nothing but spaces and the prefix
/// of the literal between them; `word` is the last word before `at`.
fn literal_name(b: &[u8], word: &Range<usize>, at: usize) -> Range<usize> {
    let spaces = |end: usize| b[..end].iter().rev().take(16).take_while(|c| **c == b' ').count();
    if word.end < at {
        return if word.end + spaces(at) == at { word.clone() } else { at..at };
    }
    // `password b"..."`.
    let end = word.start - spaces(word.start);
    if word.len() > 2 || end == word.start {
        return at..at;
    }
    let len = b[..end].iter().rev().take(64).take_while(|c| c.is_ascii_alphanumeric() || **c == b'_').count();
    end - len..end
}

/// `at` less `len`, on a character boundary.
fn clip_at(s: &str, at: usize, len: usize) -> usize {
    boundary(s, at.saturating_sub(len))
}

/// Where the text of a `%q(...)` at the start of `b` begins, and its length.
fn percent_literal(b: &[u8]) -> Option<(usize, usize)> {
    let open = 1 + usize::from(matches!(b.get(1), Some(b'q' | b'Q')));
    let close = match b.get(open)? {
        b'(' => b')',
        b'{' => b'}',
        b'[' => b']',
        b'<' => b'>',
        b'|' => b'|',
        b'!' => b'!',
        _ => return None,
    };
    let len = b[open + 1..].iter().take(1024).take_while(|c| **c != b'\n').position(|c| *c == close)?;
    Some((open + 1, len))
}

/// [`named_secret`] for a name whose value can be more than one literal. The
/// `k` of a JWK holds for its own literal only ([`named_values`]), and
/// `keys: ["a", "b"]` is mostly a list of names.
fn named_region(name: &str) -> Named {
    if JWK_PRIVATE.contains(&name) || name.eq_ignore_ascii_case("keys") {
        return Named::No;
    }
    named_secret(name)
}

/// Where the first character of the line at `start` is that is not white space.
/// `known` keeps it, so that the white space is read once for each line.
fn first_text(b: &[u8], start: usize, known: &mut Option<usize>) -> usize {
    *known.get_or_insert_with(|| start + b[start..].iter().take_while(|c| **c != b'\n' && c.is_ascii_whitespace()).count())
}

fn kind(open: u8) -> usize {
    match open {
        b'(' => 0,
        b'[' => 1,
        _ => 2,
    }
}

/// The last 128 bytes of a name: more is not one.
fn clip(s: &str) -> &str {
    &s[boundary(s, s.len().saturating_sub(128))..]
}

/// The word that ends just before the spaces before `at`.
fn word_before(b: &[u8], at: usize) -> Range<usize> {
    let end = at - b[..at].iter().rev().take(4).take_while(|c| **c == b' ').count();
    if end == at {
        return at..at;
    }
    let len = b[..end].iter().rev().take(64).take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b':' | b'<' | b'>')).count();
    end - len..end
}

/// The length of `<...>` at the start of `b` when it holds types only.
fn generic(b: &[u8]) -> Option<usize> {
    let mut depth = 0usize;
    for (i, c) in b.iter().enumerate().take(96) {
        match c {
            b'<' => depth += 1,
            b'>' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            c if c.is_ascii_alphanumeric() || matches!(c, b'_' | b':' | b',' | b' ' | b'&' | b'\'' | b'[' | b']' | b'.' | b'*') => {}
            _ => return None,
        }
    }
    None
}

/// Code or JSON inside a literal: `s` with its escaped quotation marks as
/// plain ones and the others as spaces, at the same places.
fn escaped_quotes(s: &str) -> Option<String> {
    if !s.contains("\\\"") && !s.contains("\\'") {
        return None;
    }
    let mut out = String::with_capacity(s.len());
    let mut slashes = 0;
    for c in s.chars() {
        match c {
            '\\' => {
                slashes += 1;
                continue;
            }
            '"' | '\'' if slashes > 0 => {
                out.extend(std::iter::repeat_n(' ', slashes));
                out.push(c);
            }
            '"' | '\'' => out.push(' '),
            c => {
                out.extend(std::iter::repeat_n('\\', slashes));
                out.push(c);
            }
        }
        slashes = 0;
    }
    out.extend(std::iter::repeat_n('\\', slashes));
    Some(out)
}

/// Literals in literals deeper than this are not read.
const MAX_INNER: usize = 4;

/// Rules 3 and 4 for the text of the literals in `s`, as the one who gets it
/// reads it: `sh("openssl enc -k \"x\"")`, `"[\"-k\", \"x\"]"`; and for the text
/// of the literals in that.
fn inner_values(s: &str, spans: &mut Vec<Range<usize>>) {
    let escapes = ["\\\"", "\\'", "\"\"", "''", "`\"", "u0022", "u0027", "x22", "x27", "&quot;", "&apos;", "&#"];
    let has = |s: &str| escapes.iter().any(|e| s.contains(e));
    // `"SELECT DES_ENCRYPT(a, 'x')"`: a call in a literal of the other kind.
    let calls = |s: &str| s.contains('(') && s.contains('\'') && s.contains(['"', '`']);
    let commands = Commands::of(s, true);
    let mut outer: Vec<Visible> = Vec::new();
    while outer.len() < MAX_INNER {
        let text = outer.last().map_or(s, Visible::text);
        // The names of the commands and escapes: most texts have none.
        let known = has(text) || outer.is_empty() && (commands.any() || commands.mysql);
        if !known && !(outer.is_empty() && calls(text)) {
            return;
        }
        let (inner, other) = without_quotes(text);
        // Both kinds of quotation mark, but none in a literal behind a bracket.
        let nested = inner.text().split('\n').any(|l| l.find('(').is_some_and(|open| l[open..].contains(['"', '\''])));
        if !known && !nested {
            return;
        }
        let mut inside = Vec::new();
        command_values(inner.text(), true, &mut inside);
        // `escaped_quotes` has read the ones after a backslash.
        if other || inner.text().contains(['"', '\'']) {
            if other {
                named_values(inner.text(), &mut inside);
            }
            code_literals(inner.text(), &mut inside);
            // A value ends with the literal that it is in.
            for r in &mut inside {
                r.end = inner.text()[r.clone()].find('\n').map_or(r.end, |n| r.start + n);
            }
        }
        outer.push(inner);
        spans.extend(inside.into_iter().map(|r| outer.iter().rev().fold(r, |r, text| text.whole(r))));
    }
}

/// The text of the literals in `s`: each quotation mark that opens or closes one
/// is an end of a line, those that are escaped in one are plain, and literals
/// that an operator joins are one. A variable between two is `$v`. Also whether
/// something else than a backslash escapes a quotation mark in it: a second one,
/// `&quot;`, `\u0022`.
fn without_quotes(s: &str) -> (Visible<'static>, bool) {
    let b = s.as_bytes();
    let (mut out, mut gaps, mut gone) = (String::with_capacity(s.len()), Vec::new(), 0usize);
    let mut other = false;
    // The quotation mark of the literal that is open, and whether there are three.
    let mut open: Option<(u8, bool)> = None;
    // Whether a literal between doubled quotation marks is open in it.
    let mut in_doubled = false;
    // Backticks in the literal: PowerShell escapes with one.
    let mut ticks = 0usize;
    let mut leave = |out: &String, n: usize| {
        gone += n;
        if n > 0 {
            gaps.push((out.len(), gone));
        }
    };
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if !matches!(c, b'\\' | b'"' | b'\'' | b'`' | b'&' | b'\n') {
            let len = b[i..].iter().take_while(|c| !matches!(c, b'\\' | b'"' | b'\'' | b'`' | b'&' | b'\n')).count();
            out.push_str(&s[i..i + len]);
            i += len;
            continue;
        }
        if let Some((quote, len)) = written_quote(&b[i..]) {
            leave(&out, len - 1);
            out.push(quote);
            other = true;
            i += len;
            continue;
        }
        let three = matches!(c, b'"' | b'\'') && b[i..].starts_with(&[c, c, c]);
        match (c, open) {
            (b'\\', _) => {
                let slashes = b[i..].iter().take_while(|c| **c == b'\\').count();
                i += slashes;
                let quote = b.get(i).filter(|c| matches!(c, b'"' | b'\'' | b'`'));
                // `\\u0022` in a text that is in a literal itself.
                let number = slashes % 2 == 0 && [&b"u00"[..], b"x2"].iter().any(|n| b[i..].starts_with(n));
                let kept = if quote.is_some() || number { slashes / 2 } else { slashes };
                out.extend(std::iter::repeat_n('\\', kept));
                leave(&out, slashes - kept);
                if let Some(quote) = quote.filter(|_| slashes % 2 == 1) {
                    out.push(char::from(*quote));
                    i += 1;
                }
            }
            (b'\n', _) => {
                open = open.filter(|o| o.1 || o.0 == b'`');
                out.push('\n');
                i += 1;
            }
            (b'"' | b'\'' | b'`', None) => {
                let word = b[..i].iter().rev().take(3).take_while(|c| c.is_ascii_alphanumeric() || **c == b'_').count();
                let apostrophe = c == b'\'' && (word > 2 || word > 0 && !b[i - word..i].iter().all(|c| b"bBrRuUfFlL".contains(c)));
                if apostrophe {
                    out.push('\'');
                    i += 1;
                    continue;
                }
                (open, ticks, in_doubled) = (Some((c, three)), 0, false);
                out.push('\n');
                leave(&out, if three { 2 } else { 0 });
                i += if three { 3 } else { 1 };
            }
            (_, Some((quote, long))) if c == quote && (three || !long) => {
                let single = !long && c != b'`';
                if single && c == b'"' && b[i - 1] == b'`' && ticks % 2 == 1 {
                    out.pop();
                    leave(&out, 1);
                    out.push('"');
                    (other, ticks) = (true, 0);
                    i += 1;
                    continue;
                }
                // `""x""`, but not the empty one in `f("", y)`.
                let word = |c: Option<&u8>| c.is_some_and(|c| !c.is_ascii_whitespace() && !b",;)]}".contains(c));
                let doubled = b.get(i + 1) == Some(&c) && (in_doubled && !b[i - 1].is_ascii_whitespace() || word(b.get(i + 2)));
                if single && doubled {
                    in_doubled = !in_doubled;
                    leave(&out, 1);
                    out.push(char::from(c));
                    other = true;
                    i += 2;
                    continue;
                }
                let end = i + if long { 3 } else { 1 };
                // `"-k " + "x"`, `"-u " + user + ":x"`.
                if let Some((next, variable)) = goes_on_in_literal(b, end) {
                    if variable {
                        out.push_str("$v");
                    }
                    leave(&out, next + 1 - i - if variable { 2 } else { 0 });
                    (open, ticks) = (Some((b[next], false)), 0);
                    i = next + 1;
                    continue;
                }
                open = None;
                out.push('\n');
                leave(&out, end - i - 1);
                i = end;
            }
            _ => {
                ticks += usize::from(c == b'`');
                out.push(char::from(c));
                i += 1;
            }
        }
    }
    (Visible::Some(out, gaps), other)
}

/// A quotation mark at the start of `b` that is written as the number or the name
/// of its character, and the length of that.
fn written_quote(b: &[u8]) -> Option<(char, usize)> {
    let forms: [(&[u8], char); 10] = [
        (b"&quot;", '"'),
        (b"&#34;", '"'),
        (b"&#x22;", '"'),
        (b"&apos;", '\''),
        (b"&#39;", '\''),
        (b"&#x27;", '\''),
        (b"\\u0022", '"'),
        (b"\\x22", '"'),
        (b"\\u0027", '\''),
        (b"\\x27", '\''),
    ];
    forms.into_iter().find(|(form, _)| b.starts_with(form)).map(|(form, quote)| (quote, form.len()))
}

/// Where the next literal opens, if the text goes on in it after a literal that
/// ends before `at`, and whether a variable is between the two.
fn goes_on_in_literal(b: &[u8], at: usize) -> Option<(usize, bool)> {
    let len = b[at..].iter().take(96).position(|c| matches!(c, b'"' | b'\'' | b'`' | b',' | b';' | b'{' | b'}'))?;
    let gap = &b[at..at + len];
    if !matches!(b[at + len], b'"' | b'\'' | b'`') {
        return None;
    }
    // The prefix of the literal.
    let gap = &gap[..gap.len() - gap.iter().rev().take(2).take_while(|c| matches!(c, b'b' | b'r' | b'f' | b'$' | b'@' | b'L')).count()];
    let gap = gap.trim_ascii();
    let operator = |c: Option<&u8>| matches!(c, Some(b'+' | b'.' | b'&'));
    if gap.iter().all(|c| c.is_ascii_whitespace() || matches!(c, b'+' | b'.' | b'&' | b'\\')) {
        return Some((at + len, false));
    }
    let mut depth = 0i32;
    let balanced = gap.iter().all(|c| {
        depth += i32::from(*c == b'(') - i32::from(*c == b')');
        depth >= 0 && *c != b'\n' && *c != b'='
    });
    (operator(gap.first()) && operator(gap.last()) && gap.len() > 2 && balanced && depth == 0).then_some((at + len, true))
}

/// The value after the name in `${AES_KEY:-x}` of a shell and in
/// `${aes.key:x}` of a Spring or Compose file.
fn template_defaults(s: &str, spans: &mut Vec<Range<usize>>) {
    let b = s.as_bytes();
    let mut from = 0;
    while let Some(at) = s[from..].find("${").map(|i| i + from + 2) {
        let of_name = |c: &&u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.');
        let end = at + b[at..].iter().take(128).take_while(of_name).count();
        // A shell takes `-` without a colon too, and Spring a name with one.
        let start = end + b[end..].iter().take(2).take_while(|c| matches!(c, b':' | b'-' | b'=' | b'?' | b'+')).count();
        from = end;
        if start == end || named_secret(last_name(&s[at..end])) == Named::No {
            continue;
        }
        let len = b[start..].iter().take(MAX_READ).take_while(|c| !matches!(c, b'}' | b'\n' | b'"' | b'`')).count();
        let stop = boundary(s, start + len);
        let value = &s[start..stop];
        // `${KEY:?not set}` is a message.
        if b.get(stop) == Some(&b'}')
            && b[start - 1] != b'?'
            && !value.starts_with('$')
            && !(is_algorithm_text(value) && !is_plain_text(value))
        {
            spans.push(start..stop);
        }
        from = stop.max(end);
    }
}

/// Where the quotation marks of each kind are that no backslash escapes.
fn plain_quotes(b: &[u8]) -> [(u8, Vec<usize>); 2] {
    let mut out = [(b'"', Vec::new()), (b'\'', Vec::new())];
    let mut slashes = 0;
    for (i, c) in b.iter().enumerate() {
        if *c == b'\\' {
            slashes += 1;
            continue;
        }
        if let Some((_, at)) = out.iter_mut().find(|(q, _)| q == c).filter(|_| slashes % 2 == 0) {
            at.push(i);
        }
        slashes = 0;
    }
    out
}

/// The text of each literal between two `quotes` of one kind, in order. The
/// apostrophe of a word (`don't`, `users'`) starts none, but `b'x'` does.
fn plain_literals(b: &[u8], quotes: &[(u8, Vec<usize>); 2]) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let mut next = [0, 0];
    loop {
        let first = |k: usize| quotes[k].1.get(next[k]).copied();
        let k = match (first(0), first(1)) {
            (Some(a), Some(b)) => usize::from(b < a),
            (Some(_), None) => 0,
            (None, Some(_)) => 1,
            (None, None) => return out,
        };
        let start = quotes[k].1[next[k]];
        next[k] += 1;
        if k == 1 {
            let word = b[..start].iter().rev().take(3).take_while(|c| c.is_ascii_alphanumeric()).count();
            let prefix = word < 3 && b[start - word..start].iter().all(|c| b"brufBRUFL".contains(c));
            if word > 0 && !(prefix && b.get(start + 1).is_some_and(|c| !c.is_ascii_whitespace())) {
                continue;
            }
        }
        // Without an end it is none.
        let Some(end) = quotes[k].1.get(next[k]).copied() else { continue };
        out.push(start + 1..end);
        for (k, (_, at)) in quotes.iter().enumerate() {
            next[k] += at[next[k]..].partition_point(|q| *q <= end);
        }
    }
}

/// Rules 3 and 4 in code, see [`Reader`]. A second and a third reading pass
/// over the first quotation mark of each line when one of them has no partner,
/// or when a literal holds what may be a call; the results count together.
fn code_literals(s: &str, spans: &mut Vec<Range<usize>>) {
    let mut first = Reader::new(s, false);
    first.read(Pass::default());
    spans.append(&mut first.spans);
    if !first.odd {
        return;
    }
    let (single, double) = (s.contains('\''), s.contains('"'));
    for pass in [Pass { single, double: false }, Pass { single: false, double }, Pass { single, double }] {
        let mut again = Reader::new(s, false);
        again.read(pass);
        // What starts like the text between two literals is just that.
        let between = |r: &Range<usize>| s[r.clone()].starts_with([',', ')', ' ', '+', '.', ';', ']', '}', ':', '(']);
        spans.extend(again.spans.into_iter().filter(|r| !between(r)));
    }
}

/// Rule 5: random-looking runs, alone or in parts.
fn random_runs(s: &str, runs: &[Range<usize>], keep_digests: bool, spans: &mut Vec<Range<usize>>) {
    let plain = |r: &Range<usize>| unescaped(&s[r.clone()]);
    // The `=` after a value must not decide on it either.
    let random = |run: &str| is_random(run) || run.ends_with('=') && is_random(run.trim_end_matches('='));
    let digest = |r: &Range<usize>| {
        keep_digests
            && [("sha256:", 64), ("sha384:", 96), ("sha512:", 128), ("sha256/", 64)]
                .iter()
                .any(|(p, n)| (s[..r.start].ends_with(p) && r.len() == *n) || (r.len() == n + p.len() && s[r.clone()].starts_with(p)))
    };
    for r in runs {
        if r.len() < MIN_RANDOM || digest(r) || is_go_version(&s[r.clone()]) {
            continue;
        }
        if !random(&plain(r)) {
            continue;
        }
        // In a path of words with one random part, only that part.
        let (mut at, mut parts) = (r.start, Vec::new());
        let path = s[r.clone()].split('/').all(|p| {
            let part = at..at + p.len();
            at = part.end + 1;
            let random = p.len() >= MIN_RANDOM && random(p);
            if random {
                parts.push(after_kind(s, part));
            }
            random || is_words(p)
        });
        if path && !parts.is_empty() {
            spans.append(&mut parts);
        } else {
            spans.push(r.clone());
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
            // `getenv("PASSPHRASE", "x")`: the name of one stays.
            let names = |p: &str| named_secret(p) == Named::Secret && p.bytes().all(|c| c.is_ascii_alphabetic() || c == b'_');
            let one_long = lists && parts.iter().any(|p| long(p));
            for (m, p) in members.iter().zip(&parts) {
                let mask = if lists { !one_long && !is_words(p) && !names(p) } else { !is_algorithm_text(p) || p.len() < 4 };
                if mask {
                    spans.push(runs[*m].clone());
                }
            }
        }
    }
}

/// The parts of the runs between their escapes that show sixteen hexadecimal
/// digits in a row with those of the escape before: a report shows the escape as
/// it is written, and the digits of `\u002f` count with those after it.
fn long_hex(s: &str, runs: &[Range<usize>], spans: &mut Vec<Range<usize>>) {
    let b = s.as_bytes();
    for r in runs.iter().filter(|r| r.len() >= MIN_RANDOM) {
        let (mut from, mut escape) = (r.start + lead(b, r), r.start);
        let mut at = from;
        while at <= r.end {
            let n = if at < r.end { escaped(&b[at..]) } else { 1 };
            if n == 0 {
                at += 1;
                continue;
            }
            if from < at && escape < from && has_long_hex(&s[escape..at]) {
                spans.push(from..at);
            }
            (escape, from) = (at, at + n);
            at += n;
        }
    }
}

/// Whether a run is the end of a version that Go makes of a commit's time and
/// hash: `v0.0.0-20210921155107-089bfa567519`.
fn is_go_version(run: &str) -> bool {
    let b = run.strip_prefix("0-").unwrap_or(run).as_bytes();
    b.len() == 27
        && b.starts_with(b"20")
        && b[..14].iter().all(u8::is_ascii_digit)
        && b[14] == b'-'
        && b[15..].iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// `run` without the `mrk-` of a hexadecimal identifier, which says what the
/// rest names.
fn after_kind(s: &str, run: Range<usize>) -> Range<usize> {
    let r = &s[run.clone()];
    let kind = r.bytes().take_while(u8::is_ascii_lowercase).count();
    let hex = |h: &str| h.len() >= 32 && h.bytes().all(|b| b.is_ascii_hexdigit());
    match r[kind..].strip_prefix('-') {
        Some(id) if (1..=5).contains(&kind) && hex(id) => run.start + kind + 1..run.end,
        _ => run,
    }
}

/// Rule 5 for key bytes written one by one or in words: `07:08:09…`,
/// `0x07, 0x08…`, `\x07\x08…`, `7, 8, 9…`, `(byte)0x07, (byte)0x88…`,
/// `0x07u8, …`, `{0x2b7e1516, 0x28aed2a6}`, `2b7e 1516 28ae d2a6`. Eight bytes
/// or more in a row, two of them with a digit; six are a hardware address.
/// Lists of 16-bit numbers stay: those are code points of TLS.
fn byte_lists(s: &str, spans: &mut Vec<Range<usize>>) {
    let b = s.as_bytes();
    let mut i = 0;
    let mut list: Option<ByteList> = None;
    while i < b.len() {
        let inside = i > 0 && b[i - 1].is_ascii_alphanumeric() && b[i] != b'\\';
        let item = if inside { None } else { byte_item(&b[i..]) };
        if let Some(item) = item {
            let same = list.as_ref().is_some_and(|l| l.takes(&item, &b[l.end..i]));
            if !same {
                spans.extend(list.take().and_then(|l| l.secret(b)));
            }
            let l = list.get_or_insert(ByteList {
                start: i,
                end: i,
                group: item.group,
                bytes: 0,
                words: 0,
                digits: 0,
                letters: 0,
                suites: 0,
                decimal: item.decimal,
                changes: 0,
                last: i..i,
                items: 0,
            });
            l.changes += usize::from(b[l.last.clone()] != b[i..i + item.len]);
            l.last = i..i + item.len;
            l.add(&item, &b[i..i + item.len]);
            i += item.len;
            l.end = i;
            continue;
        }
        // A cast, a suffix, quotes and spaces between two values.
        let word = if inside { 0 } else { b[i..].iter().take(16).take_while(|c| c.is_ascii_alphanumeric() || **c == b'_').count() };
        let cast = |w: &[u8]| {
            let casts = [
                "byte", "sbyte", "char", "unsigned", "signed", "uchar", "u8", "i8", "u32", "u64", "as", "tobyte", "toubyte", "toint", "std",
            ];
            let w = String::from_utf8_lossy(w).to_ascii_lowercase();
            casts.contains(&w.as_str()) || (w.ends_with("_t") && w.contains("int"))
        };
        let step = match b[i] {
            _ if word > 0 => usize::from(cast(&b[i..i + word])) * word,
            b',' | b':' | b' ' | b'-' | b'\n' | b'\r' | b'\t' | b'(' | b')' | b'{' | b'}' | b'"' | b'\'' | b'.' => 1,
            _ => 0,
        };
        if step == 0 || list.as_ref().is_some_and(|l| i - l.end > 32) {
            spans.extend(list.take().and_then(|l| l.secret(b)));
        }
        i += step.max(1);
    }
    spans.extend(list.take().and_then(|l| l.secret(b)));
}

/// One value of a list.
struct ByteItem {
    /// How long it is written.
    len: usize,
    bytes: usize,
    /// Bare hexadecimal of this many digits (4 or 8), which only spaces and
    /// colons join; 0 for any other form.
    group: usize,
    /// Written in decimal.
    decimal: bool,
}

/// Values in a row.
struct ByteList {
    start: usize,
    end: usize,
    group: usize,
    /// Values of one byte, and those of four or eight that look random.
    bytes: usize,
    words: usize,
    /// Values with a digit, and with a letter of hexadecimal.
    digits: usize,
    letters: usize,
    /// Groups of four digits that a TLS cipher suite can have.
    suites: usize,
    decimal: bool,
    /// How often a value differs from the one before it: `0, 0, 0` is no key.
    changes: usize,
    last: Range<usize>,
    items: usize,
}

impl ByteList {
    /// Whether `item`, after `gap`, goes on with the list.
    fn takes(&self, item: &ByteItem, gap: &[u8]) -> bool {
        // As `(1, 2), (3, 4)` is a table and `"1", "2"` a list of names, only
        // plain separators stand between decimal numbers, or casts.
        let casts = gap.iter().any(u8::is_ascii_alphabetic);
        let plain = gap.iter().all(|c| matches!(c, b',' | b':' | b' ' | b'-' | b'\n' | b'\r' | b'\t'));
        // `68-71, 76-83` are ranges.
        if item.decimal && gap == b"-" {
            return false;
        }
        self.group == item.group
            && gap.len() <= 32
            && if item.group > 0 { gap == b" " || gap == b":" } else { plain || casts || !item.decimal }
    }

    fn add(&mut self, item: &ByteItem, text: &[u8]) {
        let hex = text.strip_prefix(b"0x").or_else(|| text.strip_prefix(b"0X")).unwrap_or(text);
        self.items += 1;
        self.digits += usize::from(hex.iter().any(u8::is_ascii_digit));
        self.letters += usize::from(!item.decimal && hex.iter().any(|c| matches!(c, b'a'..=b'f' | b'A'..=b'F')));
        self.bytes += usize::from(item.bytes == 1);
        self.suites += usize::from(item.group == 4 && [b"00", b"13", b"c0", b"cc", b"C0", b"CC"].iter().any(|p| text.starts_with(*p)));
        if item.bytes >= 4 {
            let distinct = (0..16u32).filter(|d| hex.iter().any(|c| char::from(*c).to_digit(16) == Some(*d))).count();
            self.words += usize::from(distinct >= 5);
        }
    }

    /// The range, if it is key material.
    fn secret(self, b: &[u8]) -> Option<Range<usize>> {
        // An address of IPv6 starts with one of these (IANA's assignments); of
        // 128-bit keys in the same notation, one in 50 does.
        let first = b[self.start..].iter().take(4).map(u8::to_ascii_lowercase).collect::<Vec<u8>>();
        let nets: [&[u8]; 12] = [b"2001", b"2002", b"2003", b"24", b"26", b"28", b"2a0", b"2a1", b"2c0f", b"fc", b"fd", b"fe8"];
        if self.group == 4 && self.items <= 8 && b.get(self.start + 4) == Some(&b':') && nets.iter().any(|n| first.starts_with(n)) {
            return None;
        }
        let hit = if self.group > 0 {
            // `1024 2048 3072 4096` are sizes, `c02b c02f 009c` suites of TLS.
            let mixed = self.letters * 2 >= self.items && self.digits * 2 >= self.items && self.suites * 2 < self.items;
            self.items * self.group >= 16 && mixed && (self.group == 4 || self.words * 2 > self.items)
        } else {
            (self.bytes >= 8 && self.digits >= 2) || (self.words >= if self.decimal { 4 } else { 2 } && self.words * 2 >= self.items)
        };
        (hit && self.changes > 3).then_some(self.start..self.end)
    }
}

/// The value at the start of `b`: `0x7f`, `0x7fu8`, `\x7f`, two hex digits, a
/// decimal number up to 255; `0x2b7e1516UL`; a decimal number of nine digits
/// or more; bare groups of four or eight hex digits.
fn byte_item(b: &[u8]) -> Option<ByteItem> {
    let word = |c: &u8| c.is_ascii_alphanumeric() || *c == b'_';
    let item = |len, bytes| Some(ByteItem { len, bytes, group: 0, decimal: false });
    if let [b'\\', b'x', x, y, ..] = b {
        return if x.is_ascii_hexdigit() && y.is_ascii_hexdigit() { item(4, 1) } else { None };
    }
    if let [b'\\', b'u', b'0', b'0', x, y, ..] = b {
        return if x.is_ascii_hexdigit() && y.is_ascii_hexdigit() { item(6, 1) } else { None };
    }
    let len = b.iter().take(33).take_while(|c| word(c)).count();
    if len == 0 || len > 32 || b[0] == b'_' {
        return None;
    }
    let text = &b[..len];
    // `0x7fu8`, `0x7f_u8`, `0x7fUL`: the suffix is no part of the value.
    let bare = |digits: &[u8]| {
        let suffix = digits.iter().position(|c| matches!(c, b'u' | b'U' | b'l' | b'L' | b'i')).unwrap_or(digits.len());
        let (value, rest) = digits.split_at(suffix);
        let known = rest.iter().all(|c| matches!(c, b'u' | b'U' | b'l' | b'L' | b'i' | b'z' | b's' | b'e') || c.is_ascii_digit())
            && rest.len() <= 5;
        known.then(|| value.iter().filter(|c| **c != b'_').copied().collect::<Vec<u8>>())
    };
    if text.starts_with(b"0x") || text.starts_with(b"0X") {
        let hex = bare(&text[2..]).filter(|h| (1..=16).contains(&h.len()) && h.iter().all(u8::is_ascii_hexdigit))?;
        return item(
            len,
            match hex.len() {
                1 | 2 => 1,
                3 | 4 => 2,
                5..=8 => 4,
                _ => 8,
            },
        );
    }
    // `0b01001101`, not `0b`.
    if text.starts_with(b"0b") && text[2..].iter().filter(|c| matches!(c, b'0' | b'1')).count() == 8 {
        return item(len, 1);
    }
    let point = b.get(len) == Some(&b'.') && b.get(len + 1).is_some_and(u8::is_ascii_digit);
    if let Some(n) = bare(text).filter(|n| !n.is_empty() && n.iter().all(u8::is_ascii_digit) && !point) {
        let small = n.len() <= 3 && n.iter().fold(0u32, |v, c| v * 10 + u32::from(c - b'0')) <= 255;
        if small || n.len() >= 9 {
            return Some(ByteItem { len, bytes: if small { 1 } else { 4 }, group: 0, decimal: true });
        }
    }
    let hex = text.iter().all(u8::is_ascii_hexdigit);
    match len {
        2 if hex => item(2, 1),
        4 | 8 if hex => Some(ByteItem { len, bytes: len / 2, group: len, decimal: false }),
        _ => None,
    }
}

// --------------------------------------------------- words and algorithms

/// The shortest text that can count as random.
const MIN_RANDOM: usize = 16;

/// Names of algorithms, protocols, modes, encodings and providers, lower
/// case, without their sizes. A text made of these is shown whatever name it
/// is given ([`is_algorithm_text`]). `confcmd` ends a directive of
/// Apache httpd, `SSLOpenSSLConfCmd`, that looks random without it.
static ALGORITHM_WORDS: LazyLock<HashSet<&str>> = LazyLock::new(|| {
    "algorithm nid cc asymmetric symmetric usage purpose aead aeadwith aes aesni alg all and anon anonymous ansi any argon aria ascii ascon asn base bc bcfips bcrypt bf bike bip \
     bits blake blowfish bouncycastle brainpool brainpoolp bytes camellia cast cbc ccm cert cfb chacha cipher classic cmac com \
     conscrypt cross crypto crystals cshake csidh ctr cts curve curvesm decrypt default der derive des desede dh dhe diffie \
     digest dilithium draft dsa dss dtls eax ec ecb ecc ecdh ecdhe ecdsa ecies ecmqv ed eddsa ede edh edwards eecdh elgamal \
     encrypt encryption es etm exchange export faest falcon fallback ffdh ffdhe fips fn fndsa frodo frodokem frp gcm gdh gmac \
     gost grain group hash hawk hc hellman hex high hkdf hmac hpke hqc hs hsm hss hybrid id idea ietf ike ikev isap jce jwk \
     kangaroo kdf keccak kem kex key kmac kmacxof krb kw kwp kyber latin lea less libssh lms low mac mayo mceliece md medium mgf \
     mirath ml mldsa mlkem modp montgomery mqom mqv newhope nist nistp noise none nopadding ntru null oaep oaepwith ocb oct ofb \
     oid okp openpgp openssh openssl org padding parallel pbe pbes pbewith pbkdf pem perk picnic pkcs plus poly pq present prf \
     confcmd prime private ps psk pss public rabbit rainbow raw rc renegotiation rijndael ripemd rmd rs rsa rsae rsaes rsassa ryde saber \
     salsa scrypt scsv sdith seclevel secp secret sect seed serpent sha shake sidh sig sign signature sike simon simple siv sk \
     skein slh slhdsa slip sm snova sntrup speck sphincs spki sqisign srp ssh ssl streebog strength strict suite sunec sunjce \
     sunrsasign tdea tdes tdh threefish tiger tls triple tripledes trivium tuple turbo turboshake twofish umac unwrap uov utf \
     verify whirlpool with withrsa wrap wtls x xchacha xdh xmss xmssmt xof xsalsa xts xwing zuc"
        .split_whitespace()
        .collect()
});

/// Those of [`ALGORITHM_WORDS`] that are ordinary words as well. Alone they
/// name an algorithm; with digits only when those are a size
/// (`falcon512`, not `rabbit42`).
static ORDINARY_WORDS: LazyLock<HashSet<&str>> = LazyLock::new(|| {
    "all any base bike cast classic cross crypto curve default draft exchange export falcon grain group hash hawk high id idea \
     kangaroo key low mac medium noise padding picnic present prime private public purpose rabbit rainbow raw saber secret seed \
     serpent sign signature simon simple speck strength strict suite tiger triple turbo usage verify with wrap"
        .split_whitespace()
        .collect()
});

/// Whether `digits` after an ordinary word are a size, a level or a version.
fn is_size(digits: &str) -> bool {
    digits.len() == 1
        || digits.parse::<u32>().is_ok_and(|n| {
            (n <= 16384 && n % 8 == 0) || matches!(n, 12 | 14 | 15 | 18 | 20 | 163 | 191 | 233 | 239 | 283 | 409 | 521 | 571 | 25519)
        })
}

/// Whether `s` names no algorithm that is not an ordinary word too: such a
/// text can be a password as well.
fn is_plain_text(s: &str) -> bool {
    let mut words = s.split(|c: char| !c.is_ascii_alphabetic()).filter(|w| w.len() > 1).peekable();
    words.peek().is_some() && words.all(|w| ORDINARY_WORDS.contains(w.to_ascii_lowercase().as_str()))
}

/// Whether the value of the constant `name` can be shown: it only names
/// algorithms or is a size, and the name does not say that it is a secret.
pub fn is_shown_constant(name: &str, value: &str) -> bool {
    match named_secret(last_name(name)) {
        Named::Secret => false,
        Named::Key => is_algorithm_text(value) && !is_plain_text(value),
        Named::No => is_algorithm_text(value),
    }
}

/// Words that are common in code and are short or have no vowel, so that
/// they would look like parts of random text.
static CODE_WORDS: LazyLock<HashSet<&str>> = LazyLock::new(|| {
    "algorithms an arn as at aws be btn by cfg cmd cms config crl crypt cs csr css ctx cvs db dev dll do drbg env eq err eu evp \
     exec ext fmt gcp go gpg grpc hsm html http https ids if img impl in init io ip is it iv jca jdbc jks jose js json jwa jwe \
     jws jwt keys keyspec kms ldap len lib libs mgr mldsatls mlx msg mtls mut my no npm npx ns nsa num ocsp of ok on or os otp \
     param params pct pdf pgp pk pkey pkg pki pqc prng prod provider ptr pub pwd py pypi rb req res rfc rng rpc rsp rustls rx sql \
     src srv starttls std str svc sync sys tcp tmp to tostring tpm ts tx txt ui up uri url us usr vec vm vms vpn xhr xml yml"
        .split_whitespace()
        .collect()
});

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
        for end in i + 2..=word.len().min(i + 16) {
            reached[end] |= ALGORITHM_WORDS.contains(&word[i..end]);
        }
    }
    reached[word.len()]
}

/// Whether `s` is an object identifier: `1.2.840.113549.1.1.11`. An address
/// of IPv4 is one only when it could be both.
fn is_oid(s: &str) -> bool {
    let arc = |a: &str| (1..=7).contains(&a.len()) && a.bytes().all(|c| c.is_ascii_digit()) && (a.len() == 1 || !a.starts_with('0'));
    s.len() <= 64
        && s.starts_with(['0', '1', '2'])
        && s.as_bytes().get(1) == Some(&b'.')
        && s.split('.').count() > 3
        && s.split('.').all(arc)
}

/// Whether `s` holds nothing but names of algorithms, encodings and
/// providers with their sizes, versions and separators: `AES/GCM/NoPadding`,
/// `SHA256withECDSA`, `ECDHE-RSA-AES256-GCM-SHA384:!aNULL`, `utf-8`, `2048`.
pub fn is_algorithm_text(s: &str) -> bool {
    if s.is_empty() || s.len() > 2048 || !s.is_ascii() {
        return false;
    }
    if is_oid(s) {
        return true;
    }
    let (mut words, mut letters) = (0usize, 0usize);
    for token in s.split(|c: char| !c.is_ascii_alphanumeric()) {
        // Letters and digits in turn, whatever the case (`X25519MLKEM768`).
        let b = token.as_bytes();
        let (mut i, mut ordinary) = (0, false);
        while i < b.len() {
            let start = i;
            let digit = b[i].is_ascii_digit();
            while i < b.len() && b[i].is_ascii_digit() == digit {
                i += 1;
            }
            if digit {
                if i - start > 7 || (ordinary && !is_size(&token[start..i])) {
                    return false;
                }
                ordinary = false;
            } else if i - start == 1 {
                // `P-256`, `r1`, `v1`, `128f`.
                letters += 1;
                ordinary = false;
            } else {
                // `aNULL`, `kRSA`, `eNULL`: OpenSSL's class letters.
                let w = token[start..i].to_ascii_lowercase();
                let class = b[start].is_ascii_lowercase() && b[start + 1].is_ascii_uppercase();
                if !is_algorithm_word(&w) && !(class && is_algorithm_word(&w[1..])) {
                    return false;
                }
                words += 1;
                ordinary = ORDINARY_WORDS.contains(w.as_str());
            }
        }
    }
    if s.contains(|c: char| {
        c.is_ascii_punctuation() && !matches!(c, '-' | '_' | '/' | '.' | ':' | ',' | '+' | '!' | '@' | '=' | '(' | ')' | '*')
    }) {
        return false;
    }
    // Digits alone are a size; more of them can be a PIN. An OID has dots.
    if words == 0 && s.bytes().filter(u8::is_ascii_digit).count() > 5 && s.split('.').count() < 4 {
        return false;
    }
    // A few single letters are parts of names; many are a random string.
    letters <= 1 + words && s.len() < 16 + 24 * words
}

/// For each first letter, the letters that follow it in the words of English
/// and of code: those of the pairs that make up at least 1 in 5000 pairs of
/// the 32 000 words that occur in five or more files of the sources of about
/// 900 Rust crates. A third of all pairs is in no such word.
const COMMON_PAIRS: [&str; 26] = [
    "abcdefghiklmnprstuvwxyz",
    "abcdefijlmoprstuy",
    "abcdefghiklmnoprstuvy",
    "abcdefghilmnopqrstuvwy",
    "abcdefghiklmnopqrstuvwxy",
    "abcdefgilmnoprstuy",
    "abcdefghilmnoprstu",
    "acdehilmoprstuwy",
    "abcdefgiklmnoprstuvwxz",
    "aeosu",
    "abdeilnoprstu",
    "abcdefgiklmnoprstuvy",
    "abcdefilmnoprstu",
    "abcdefghiklmnoprstuvwy",
    "abcdefghiklmnoprstuvwxy",
    "abcdefghiklmnoprstuvwy",
    "u",
    "abcdefgiklmnoprstuvwy",
    "abcdefghiklmnopqrstuvwyz",
    "abcdefghiklmnoprstuvwxyz",
    "abcdefgilmnoprstx",
    "acdefilmnoprst",
    "acdefhilmnoprst",
    "abcdefiopstx",
    "aceilmnopst",
    "aeioz",
];
static PAIRS: LazyLock<[u32; 26]> = LazyLock::new(|| COMMON_PAIRS.map(|next| next.bytes().fold(0, |bits, c| bits | 1 << (c - b'a'))));

/// Whether the letters `a` and `b` hardly ever stand together in a word.
fn is_rare_pair(a: u8, b: u8) -> bool {
    let (a, b) = (a.to_ascii_lowercase(), b.to_ascii_lowercase());
    a.is_ascii_lowercase() && b.is_ascii_lowercase() && PAIRS[usize::from(a - b'a')] & (1 << (b - b'a')) == 0
}

/// Whether `s`, letters of one case with or without digits and nothing else
/// (base32, a generated password), does not read as words run together.
fn is_random_word(s: &str) -> bool {
    let b = s.as_bytes();
    let one_case =
        b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()) || b.iter().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit());
    if !one_case || s.len() > 256 {
        return false;
    }
    let (mut rare, mut groups, mut unknown) = (0, 0, 0);
    for seg in segments(s) {
        let l = seg.to_ascii_lowercase();
        if l.as_bytes()[0].is_ascii_digit() {
            groups += 1;
        } else if !CODE_WORDS.contains(l.as_str()) && !is_algorithm_word(&l) {
            unknown += l.len();
            rare += l.as_bytes().windows(2).filter(|w| is_rare_pair(w[0], w[1])).count();
        }
    }
    // `yyyyyyyyyyyyyyyy` is a placeholder.
    let distinct = (b'0'..=b'z').filter(|c| b.contains(c)).count();
    distinct >= 8 && unknown * 2 >= s.len() && (rare * 8 >= s.len() || (groups >= 2 && rare + groups >= 3))
}

/// Whether the text of a literal, without white space, is random as a whole:
/// base85, or a generated password. Its symbols end the runs that the other
/// tests look at. Not an expression, a pattern, a path or a format, whose
/// symbols repeat and stand between words.
fn is_random_literal(s: &str) -> bool {
    if !(MIN_RANDOM..=1024).contains(&s.len()) || !s.bytes().all(|c| c.is_ascii_graphic()) || is_algorithm_text(s) {
        return false;
    }
    // Without its escapes, and without the names of algorithms.
    let mut text = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(c) = rest.chars().next() {
        let word = rest.bytes().take_while(u8::is_ascii_alphanumeric).count();
        let mut cut = if c == '\\' { escape(rest.as_bytes()) } else { word };
        // The rest of a colour of a terminal, `[1;32m`.
        if c == '\\' && rest[cut..].starts_with('[') {
            cut += 1 + rest.bytes().skip(cut + 1).take_while(|c| c.is_ascii_digit() || *c == b';').count();
            cut += usize::from(rest[cut..].starts_with(|c: char| c.is_ascii_alphabetic()));
        }
        if c != '\\' && (word < 4 || !is_algorithm_text(&rest[..word])) {
            text.push_str(&rest[..word.max(1)]);
        }
        rest = &rest[cut.max(1)..];
    }
    // Regular expressions and formats.
    if ["0-9", "a-z", "A-Z", "a-f", "A-F", "{:"].iter().any(|p| text.contains(p)) {
        return false;
    }
    let b = text.as_bytes();
    if b.len() < MIN_RANDOM {
        return false;
    }
    let class = |c: u8| match c {
        b'a'..=b'z' => 0u8,
        b'A'..=b'Z' => 1,
        b'0'..=b'9' => 2,
        _ => 3,
    };
    let mut counts = [0usize; 4];
    let mut seen = [false; 128];
    for &c in b {
        counts[usize::from(class(c))] += 1;
        seen[usize::from(c)] = true;
    }
    let distinct = seen.iter().filter(|s| **s).count();
    // Symbols that names, paths, addresses and lists have none of.
    let strange = (0..128u8).filter(|c| seen[usize::from(*c)] && class(*c) == 3 && !b"/.-_:,@=".contains(c)).count();
    if counts.iter().filter(|n| **n > 0).count() < 3 || strange < 2 || counts[3] * 5 > b.len() * 3 {
        return false;
    }
    // Pairs that no word and no name has: a change between small letters and
    // capitals, letters and digits, or letters that do not stand together.
    let odd = b
        .windows(2)
        .filter(|w| match (class(w[0]), class(w[1])) {
            (3, _) | (_, 3) => false,
            (1, 0) => is_rare_pair(w[0], w[1]),
            (x, y) => x != y || (x < 2 && is_rare_pair(w[0], w[1])),
        })
        .count();
    let next_to_symbols = b.windows(2).filter(|w| (class(w[0]) == 3) != (class(w[1]) == 3)).count();
    let enough = if b.len() < 32 { distinct * 10 >= b.len() * 6 } else { distinct >= 20 };
    enough && odd * 8 >= b.len() && (odd + next_to_symbols) * 9 >= b.len() * 4
}

/// The length of the escape at the start of `b`, which is a backslash, or more
/// of them in a literal inside another.
fn escape(b: &[u8]) -> usize {
    let hex = |from: usize, max: usize| b.iter().skip(from).take(max).take_while(|c| c.is_ascii_hexdigit()).count();
    let n = b.iter().take_while(|c| **c == b'\\').count();
    match b.get(n) {
        Some(b'x') => n + 1 + hex(n + 1, 2),
        Some(b'u') if b.get(n + 1) == Some(&b'{') => n + 3 + hex(n + 2, 6),
        Some(b'u') => n + 1 + hex(n + 1, 4),
        Some(c) if c.is_ascii() => n + 1,
        _ => n,
    }
    .min(b.len())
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
            let known = CODE_WORDS.contains(l.as_str()) || is_algorithm_word(&l);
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
        CODE_WORDS.contains(l.as_str())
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

/// Whether `s` holds [`MIN_RANDOM`] hexadecimal digits in a row, with a letter
/// and a digit. A run is asked as it is written too: in `\u002f` and twelve
/// such digits the slash is short of it, but what a report shows is not.
fn has_long_hex(s: &str) -> bool {
    s.split(|c: char| !c.is_ascii_hexdigit())
        .any(|h| h.len() >= MIN_RANDOM && h.bytes().any(|c| c.is_ascii_digit()) && h.bytes().any(|c| c.is_ascii_alphabetic()))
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
    if digits > 0 && has_long_hex(s) {
        return true;
    }
    if is_algorithm_text(s) {
        return false;
    }
    if is_random_word(s) {
        return true;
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
