//! Private keys that have no PEM header and are not a DER file (U1b-10):
//! PuTTY, ssh.com, age, WireGuard, DNSSEC, JSON Web Keys, .NET's
//! `RSAKeyValue`, the key files of Windows (PVK, and the key blobs that
//! `.snk` files hold), OpenPGP packets and GnuPG's key files, and PEM or DER
//! text written as base64 inside another file (a Kubernetes `Secret`, a
//! kubeconfig, an `.env` file).
//!
//! Every form is known by its shape: a header, a member's name, the tags at
//! the start. Of a key's value only its characters and its length are looked
//! at; it is not decoded, and the evidence is a fixed text without any of it.
//! In base64, decoding stops at the end of a private key's header. The public
//! form of the same key gives no private key: a JWK without `d`, `age1...`,
//! `PublicKey =`, an `RSAKeyValue` without `<D>`, a public-key packet.
//!
//! A JSON Web Key is found as JSON, as JSON in a string, as a map, the
//! arguments or an object in a program, and with a member on each line (the
//! block style of YAML, TOML, a file of properties).
//!
//! Not found:
//! - a key that only its name says is one (`WG_KEY=` and 44 base64 characters,
//!   `"PrivateKey": "..."` in JSON, 32 bytes in a file without a key file's
//!   extension);
//! - a JWK that a program fills member by member (`k["d"] = ...`), or whose
//!   private member is the result of a call;
//! - PEM text encoded twice, base64 in lines that are split by anything but a
//!   line end, and the text of the other forms (WireGuard, age, PuTTY, JWK) as
//!   base64;
//! - PEM or DER as hexadecimal or as a list of bytes, and DER as base64url;
//! - Tink's key sets, the keys of Tor and Dropbear, seeds of NATS, extended
//!   private keys of BIP 32, and secret keys of `signify`.

use super::{loc, pem_label, private_key_format, read_pem_text, ssh_authority_type, Read, MAX_FINDINGS, NOT_READ};
use aegisq_core::algorithm::{self as alg, Algorithm};
use aegisq_core::{AssetKind, Finding, KeyMaterialKind, Usage};
use regex::Regex;
use std::sync::LazyLock;
use time::OffsetDateTime;

/// The character boundary of `text` at `at` or before it.
fn boundary(text: &str, at: usize) -> usize {
    (0..=at.min(text.len())).rev().find(|&i| text.is_char_boundary(i)).unwrap_or(0)
}

/// A private key at byte `at` of the text.
struct Key {
    at: usize,
    format: String,
    algorithm: Option<Algorithm>,
    /// Fixed text, or a header.
    evidence: String,
    note: Option<&'static str>,
}

impl Key {
    fn new(at: usize, format: &str, algorithm: Option<Algorithm>, evidence: &str) -> Self {
        Self { at, format: format.into(), algorithm, evidence: evidence.into(), note: None }
    }

    fn finding(self, path: &str, line: usize) -> Finding {
        let asset = AssetKind::KeyMaterial { kind: KeyMaterialKind::PrivateKey, format: self.format };
        let f = Finding::new(asset, self.algorithm, Usage::Unknown, loc(path, line), "pem.private-key")
            .with_evidence(&self.evidence)
            .with_note(NOT_READ);
        match self.note {
            Some(n) => f.with_note(n),
            None => f,
        }
    }
}

/// The private keys in `text` in any of the forms above, and the certificates
/// and public keys of PEM text that is written as base64. One pass per form.
pub(crate) fn read_other_keys(path: &str, text: &str, now: OffsetDateTime) -> Read {
    let mut read = Read::default();
    let mut keys = Vec::new();
    headers(text, &mut keys);
    json_web_keys(text, &mut keys);
    rsa_key_values(text, &mut keys);
    base64_der(text, &mut keys);
    let mut public = Vec::new();
    base64_pem(path, text, now, &mut keys, &mut public, &mut read);
    keys.sort_by_key(|k| k.at);
    public.sort_by_key(|(at, _)| *at);
    // The first ones of the file, of either kind.
    let (total, mut counted, mut newlines) = (keys.len() + public.len(), 0, 0);
    let mut line_of = |at: usize| {
        newlines += text.as_bytes()[counted..at].iter().filter(|&&b| b == b'\n').count();
        counted = at;
        newlines + 1
    };
    let (mut keys, mut public) = (keys.into_iter().peekable(), public.into_iter().peekable());
    while read.findings.len() < MAX_FINDINGS {
        let key_first = match (keys.peek(), public.peek()) {
            (Some(k), Some((at, _))) => k.at <= *at,
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (None, None) => break,
        };
        if key_first {
            read.findings.extend(keys.next().map(|k| {
                let line = line_of(k.at);
                k.finding(path, line)
            }));
        } else {
            read.findings.extend(public.next().map(|(at, mut f)| {
                f.location = loc(path, line_of(at));
                f
            }));
        }
    }
    read.blocks += total;
    read.unread += total - read.findings.len();
    read
}

/// Forms with a header or a line of their own.
static HEADERS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?P<putty>PuTTY-User-Key-File-[0-9]): *(?P<type>[a-z0-9@.-]{1,64})",
        r"|(?P<sshcom>---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----)",
        // Bech32: an X25519 key has 58 characters after the `1`.
        r"|(?i:(?P<age>AGE-SECRET-KEY-(?P<pq>PQ-)?1)[02-9AC-HJ-NP-Z]{50})",
        // WireGuard's tools take a comment after the value.
        r"|(?im:^[ \t#;]*(?P<wireguard>PrivateKey)[ \t]*=[ \t]*[A-Za-z0-9+/]{43}=[ \t]*(?:[#;].*)?\r?$)",
        // The file in a string: `"[Interface]\nPrivateKey = ..."`.
        r#"|(?i:(?:\\n|["'`])[ \t]*(?P<quoted>PrivateKey)[ \t]*=[ \t]*[A-Za-z0-9+/]{43}=(?:[ \t]|\\[rn]|["'`]|[\r\n]|$))"#,
        r"|(?m:^(?P<dnssec>Private-key-format): v1\.[0-9])",
        r"|(?m:^(?:Key: *)?\((?P<gpg>(?:protected-)?private-key)[ \t\r]*(?:\(|$))",
    ))
    .unwrap()
});

fn headers(text: &str, out: &mut Vec<Key>) {
    let marks = ["PuTTY-User-Key-File-", "---- BEGIN SSH2 ", "Private-key-format", "private-key"];
    let bytes = text.as_bytes();
    let has = |word: &[u8]| bytes.windows(word.len()).any(|w| w[0] | 0x20 == word[0] && w.eq_ignore_ascii_case(word));
    if !marks.iter().any(|m| text.contains(m)) && !has(b"privatekey") && !has(b"age-secret-key-") {
        return;
    }
    for c in HEADERS.captures_iter(text) {
        let whole = c.get(0).expect("group 0");
        let found = |name| c.name(name).map(|m| m.start());
        // In a string or after a key, such a header counts with a sign of the
        // file it begins; at the start of a line, comment signs before it or
        // not, it counts alone.
        let after = &text[whole.end()..boundary(text, whole.end() + 64)];
        let own_line = || {
            let from = whole.start().saturating_sub(40);
            let before = &bytes[from..whole.start()];
            let line = before.rsplit(|b| *b == b'\n').next().unwrap_or(before);
            let is_mark = |b: &u8| b" \t#*/>;-\xef\xbb\xbf".contains(b);
            (line.len() < before.len() || from == 0) && line.iter().all(is_mark)
        };
        if let Some(at) = found("putty") {
            if own_line() || after.contains("Encryption:") {
                let ty = ssh_authority_type(c["type"].as_bytes());
                let algorithm = ty.and_then(|t| if t == "ssh-rsa" { Some(alg::rsa(None)) } else { alg::identify(t) });
                out.push(Key::new(at, "PuTTY", algorithm, &c["putty"]));
            }
        } else if let Some(at) = found("sshcom") {
            if own_line() || after.starts_with(['\\', '\n', '\r']) {
                out.push(Key::new(at, "ssh.com", None, &c["sshcom"]));
            }
        } else if let Some(at) = found("age") {
            let (evidence, algorithm) = match c.name("pq") {
                Some(_) => ("AGE-SECRET-KEY-PQ-1...", None),
                None => ("AGE-SECRET-KEY-1...", Some(alg::x25519())),
            };
            out.push(Key::new(at, "age", algorithm, evidence));
        } else if let Some(at) = found("wireguard").or_else(|| found("quoted")) {
            out.push(Key::new(at, "WireGuard", Some(alg::x25519()), "PrivateKey = ..."));
        } else if let Some(at) = found("dnssec") {
            out.push(Key::new(at, "DNSSEC", None, "Private-key-format: v1"));
        } else if let Some(at) = found("gpg") {
            out.push(Key::new(at, "GnuPG", None, &c["gpg"]));
        }
    }
}

/// A bracket, or one of the members of a JSON Web Key that matter here, as
/// JSON, as JSON inside a string (`\"kty\"`, and `""kty""` in C#) and as the map,
/// the arguments or the object of a programming language: `{kty: 'EC'}`,
/// `dict(kty='EC')`, `['kty' => 'EC']`, `Map.of("kty", "EC")`, `{ Kty = "EC" }`.
/// A value can also be bytes (`b"..."`) or stand in backticks.
static JWK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"[{}()\[\]]|\b(?P<name>[Kk]ty|[Cc]rv|[Aa]lg|[DdKk]|[Pp]riv)(?:\\*["']{1,2})?\s*(?::|=>?|,|to\b)\s*\\*(?:[bBrRuU]{0,2}["']{1,2}|`)"#,
        r#"(?P<value>[A-Za-z0-9_+/.-]+=*)\\*["'`]"#,
    ))
    .unwrap()
});

/// What is known of the object around a place in the text.
#[derive(Default)]
struct Object<'t> {
    /// The bracket that closes it.
    end: &'static str,
    at: usize,
    kty: Option<&'t str>,
    /// `crv`, or `alg` for a type that has no curve.
    crv: Option<&'t str>,
    alg: Option<&'t str>,
    /// The members that hold a key's private part, if they hold data.
    d: bool,
    k: bool,
    private: bool,
}

impl<'t> Object<'t> {
    /// Notes the member `name` at byte `at`; `data` says that its value can be
    /// a key's.
    fn set(&mut self, name: &str, at: usize, value: &'t str, data: bool) {
        match name.to_ascii_lowercase().as_str() {
            "kty" => (self.kty, self.at) = (Some(value), at),
            "crv" => self.crv = Some(value),
            "alg" => self.alg = Some(value),
            "d" => self.d |= data,
            "k" => self.k |= data,
            _ => self.private |= data,
        }
    }

    /// Takes over the members of `inner`, whose bracket never closed: it was
    /// one in a text, as in `"kid": "a (b"`.
    fn take(&mut self, inner: Object<'t>) {
        if inner.kty.is_some() {
            (self.kty, self.at) = (inner.kty, inner.at);
        }
        self.crv = inner.crv.or(self.crv);
        self.alg = inner.alg.or(self.alg);
        self.d |= inner.d;
        self.k |= inner.k;
        self.private |= inner.private;
    }

    /// RFC 7518 section 6: `d` is the private part of RSA, EC and (RFC 8037)
    /// OKP keys, `k` the value of a symmetric key. `priv` is the private part
    /// of an `AKP` key (ML-DSA, SLH-DSA).
    fn key(&self) -> Option<Key> {
        // Azure Key Vault adds `-HSM` to the type of a key in hardware.
        let kty = self.kty?;
        let kty = kty.strip_suffix("-HSM").unwrap_or(kty);
        let (member, algorithm) = match kty {
            "RSA" if self.d => ("d", Some(alg::rsa(None))),
            "EC" if self.d => ("d", Some(alg::ec_public_key(self.crv.unwrap_or_default()))),
            "OKP" if self.d => {
                let curve = self.crv.filter(|c| matches!(*c, "Ed25519" | "Ed448" | "X25519" | "X448"));
                ("d", curve.and_then(alg::identify))
            }
            "AKP" if self.private => {
                let known = |a: &&str| a.starts_with("ML-DSA-") || a.starts_with("SLH-DSA-");
                ("priv", self.alg.filter(known).and_then(alg::identify))
            }
            "oct" if self.k => ("k", None),
            _ => return None,
        };
        let mut key = Key::new(self.at, &format!("JWK, {kty}"), algorithm, &format!("JSON Web Key of type {kty} with the member {member}"));
        if kty == "oct" {
            key.note = Some("a symmetric key: it is as secret as a private key, and listed as one");
        }
        Some(key)
    }
}

/// Deeper than any key set; a text of braces must not fill the memory.
const MAX_DEPTH: usize = 64;

/// Each key once, though more than one way to read the text finds it.
///
/// A bracket in a string or a comment is none, but what is a string is not
/// certain: an object can stand inside one (`"{\"kty\": ...}"`), and an
/// apostrophe opens none. So the text is read with every bracket, and with
/// those outside of strings and comments only, for each way that the quotation
/// marks of the object can be written.
fn json_web_keys(text: &str, out: &mut Vec<Key>) {
    if !text.contains("kty") && !text.contains("Kty") {
        return;
    }
    let mut keys = Vec::new();
    objects(text, None, &mut keys);
    for mark in ["", "\\", "\""] {
        let written = |kty: &str| ["\"", "'"].iter().any(|q| text.contains(&format!("{kty}{mark}{q}")));
        if mark.is_empty() || written("kty") || written("Kty") {
            objects(text, Some(mark), &mut keys);
        }
    }
    lines(text, &mut keys);
    // The reading that says most about the key: another can miss its curve.
    let unsaid = |k: &Key| k.algorithm.as_ref().map_or(2, |a| u8::from(a.name == "EC"));
    keys.sort_by_key(|k| (k.at, unsaid(k)));
    keys.dedup_by_key(|k| k.at);
    out.extend(keys);
}

/// Tells which places of a text are in a string or a comment. Asked for one
/// place after the other, it passes the text once.
struct Strings<'t> {
    text: &'t [u8],
    /// What stands before a quotation mark that opens or closes a string: a
    /// backslash, or in C# the same mark once more.
    mark: &'static str,
    at: usize,
    /// The quotation mark of the open string.
    open: Option<u8>,
}

impl Strings<'_> {
    /// Whether the byte at `place` is in a string or a comment. No string goes
    /// over the end of a line here: one apostrophe must not hide the rest.
    fn cover(&mut self, place: usize) -> bool {
        let b = self.text;
        while self.at < place {
            let (i, rest) = (self.at, &b[self.at..]);
            self.at += 1;
            if rest[0] == b'\n' {
                self.open = None;
            } else if matches!(rest[0], b'"' | b'\'' | b'`') {
                let doubled = rest.get(1) == Some(&rest[0]);
                let slashes = b[..i].iter().rev().take(8).take_while(|c| **c == b'\\').count();
                let (marked, len) = match self.mark {
                    "" => (slashes % 2 == 0, 1),
                    "\\" => (slashes == 1, 1),
                    _ => (doubled, 2),
                };
                if marked && self.open.is_none_or(|open| open == rest[0]) {
                    self.open = if self.open.is_some() { None } else { Some(rest[0]) };
                    self.at = i + len;
                }
            } else if self.open.is_none() {
                let space = i == 0 || b[i - 1].is_ascii_whitespace();
                let end = if (rest.starts_with(b"//") && (i == 0 || b[i - 1] != b':')) || (rest[0] == b'#' && space) {
                    // Of an object in a string, a line end can be written `\n`.
                    rest.iter().position(|c| *c == b'\n')
                } else if rest.starts_with(b"/*") {
                    rest.windows(2).skip(2).position(|w| w == b"*/").map(|n| n + 4)
                } else {
                    continue;
                };
                self.at = i + end.unwrap_or(rest.len());
            }
        }
        self.at > place || self.open.is_some()
    }
}

/// The keys of the objects in `text`. With `mark`, brackets in strings and
/// comments are left out ([`Strings`]).
fn objects(text: &str, mark: Option<&'static str>, out: &mut Vec<Key>) {
    let mut strings = mark.map(|mark| Strings { text: text.as_bytes(), mark, at: 0, open: None });
    let mut open: std::collections::VecDeque<Object> = Default::default();
    for c in JWK.captures_iter(text) {
        let whole = c.get(0).expect("group 0");
        let (Some(name), Some(value)) = (c.name("name"), c.name("value")) else {
            if strings.as_mut().is_some_and(|s| s.cover(whole.start())) {
                continue;
            }
            let end = match whole.as_str() {
                "{" => "}",
                "(" => ")",
                "[" => "]",
                // A bracket that nothing opened is part of a text, and so is
                // `)` in an object that opened after the `(`: `{ // 1) the key`.
                close => {
                    let inner = open.iter().rev().take_while(|o| close == "}" || o.end != "}");
                    if !inner.into_iter().any(|o| o.end == close) {
                        continue;
                    }
                    while let Some(o) = open.pop_back() {
                        if o.end == close {
                            out.extend(o.key());
                            break;
                        }
                        if let Some(outer) = open.back_mut() {
                            outer.take(o);
                        }
                    }
                    continue;
                }
            };
            if open.len() == MAX_DEPTH {
                // The brackets before it were never closed; its members count.
                out.extend(open.pop_front().and_then(|o| o.key()));
            }
            open.push_back(Object { end, ..Object::default() });
            continue;
        };
        if let Some(o) = open.back_mut() {
            o.set(name.as_str(), name.start(), value.as_str(), is_data(value.as_str()));
        }
    }
    // A file that ends inside a key.
    while let Some(o) = open.pop_back() {
        match (o.key(), open.back_mut()) {
            (Some(key), _) => out.push(key),
            (None, Some(outer)) => outer.take(o),
            (None, None) => {}
        }
    }
}

/// 16 characters are 12 bytes: less is no key, `...` a placeholder.
fn is_data(value: &str) -> bool {
    value.len() >= 16 && !value.contains('.')
}

/// A member of a JSON Web Key on a line of its own: `kty: EC`, `- "kty": 'EC'`,
/// `kty = "EC"`, `jwk.kty=EC`. A line that ends in a comma is one of an object
/// in brackets, which [`objects`] reads.
static MEMBER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"^(?P<prefix>[A-Za-z0-9_.-]{1,64}\.)?(?P<quote>["']?)(?P<name>[Kk]ty|[Cc]rv|[Aa]lg|[DdKk]|[Pp]riv)["']?[ \t]*(?::[ \t]|:$|=)[ \t]*"#,
        r#"(?:!![a-z]+[ \t]+)?(?:["'](?P<value>[A-Za-z0-9_+/.-]+=*)["']|(?P<bare>[A-Za-z0-9_+/.-]+=*)|(?P<later>[|>][0-9+-]{0,2})?)[ \t]*(?:[#;].*)?$"#,
    ))
    .unwrap()
});

/// The members of one key on lines of the same indentation.
struct Group<'t> {
    column: usize,
    prefix: &'t str,
    members: Object<'t>,
    /// The member whose value stands on the lines after it.
    later: Option<(&'t str, usize)>,
}

/// The keys that have a member on each line. A group ends where a line has less
/// indentation, where a new item of a list or a table starts, and where the
/// names have another prefix.
fn lines<'t>(text: &'t str, out: &mut Vec<Key>) {
    let mut open: Vec<Group<'t>> = Vec::new();
    let mut at = 0;
    for line in text.split_inclusive('\n') {
        let start = at;
        at += line.len();
        // `- ` opens an item, and what follows stands in a column of its own.
        let (mut rest, mut item) = (line.trim_end(), false);
        let whole = rest.len();
        loop {
            rest = rest.trim_start_matches([' ', '\t', '\u{feff}']);
            match rest.strip_prefix('-').filter(|r| r.starts_with([' ', '\t'])) {
                Some(after) => (rest, item) = (after, true),
                None => break,
            }
        }
        if rest.is_empty() || rest.starts_with('#') {
            continue;
        }
        let offset = whole - rest.len();
        // A byte-order mark is no indentation.
        let column = offset - if line.starts_with('\u{feff}') { '\u{feff}'.len_utf8() } else { 0 };
        let ends = |g: &Group| g.column > column || (g.column == column && (item || rest.starts_with('[') || rest.starts_with("---")));
        while open.last().is_some_and(ends) {
            out.extend(open.pop().and_then(|g| g.members.key()));
        }
        if let Some(g) = open.last_mut().filter(|g| g.column < column) {
            if let Some((name, place)) = g.later.take() {
                let value = rest.trim_matches(['"', '\'']);
                let plain = value.bytes().all(|b| b.is_ascii_alphanumeric() || b"_+/-=".contains(&b));
                g.members.set(name, place, value, plain && is_data(value));
            }
        }
        // No member is longer than the largest key: ML-DSA's `priv` is a seed,
        // the `d` of RSA with 16384 bits has 2731 characters.
        let Some(c) = (rest.len() <= 8192).then(|| MEMBER.captures(rest)).flatten() else { continue };
        let prefix = c.name("prefix").map_or("", |m| m.as_str());
        if open.last().is_some_and(|g| g.column == column && g.prefix != prefix) {
            out.extend(open.pop().and_then(|g| g.members.key()));
        }
        if open.last().is_none_or(|g| g.column < column) {
            if open.len() == MAX_DEPTH {
                out.extend(open.remove(0).members.key());
            }
            open.push(Group { column, prefix, members: Object::default(), later: None });
        }
        let (Some(name), Some(g)) = (c.name("name"), open.last_mut()) else { continue };
        let place = start + offset + name.start();
        g.later = None;
        if let Some(value) = c.name("value") {
            g.members.set(name.as_str(), place, value.as_str(), is_data(value.as_str()));
        } else if let Some(value) = c.name("bare") {
            // Without quotes it could be a name in a program.
            let v = value.as_str();
            let has = |of: fn(&u8) -> bool| v.as_bytes().iter().any(of);
            let mixed = has(u8::is_ascii_digit) && has(u8::is_ascii_uppercase) && has(u8::is_ascii_lowercase);
            g.members.set(name.as_str(), place, v, mixed && is_data(v));
        } else {
            g.later = Some((name.as_str(), place));
        }
    }
    out.extend(open.into_iter().filter_map(|g| g.members.key()));
}

/// .NET's `RSA.ToXmlString(true)` and `DSA.ToXmlString(true)`; the elements
/// of XML signatures (RFC 3275), with `D` or `X` for the private part.
static KEY_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?:<|&lt;|\\u003[cC])(?:(?P<end>/)?(?:[A-Za-z0-9]{1,16}:)?(?P<kind>RSA|DSA)KeyValue\b",
        r"|(?:[A-Za-z0-9]{1,16}:)?(?P<part>[DX])(?:>|&gt;|\\u003[eE])[\s\\rnt]*[A-Za-z0-9+/]{16})",
    ))
    .unwrap()
});

fn rsa_key_values(text: &str, out: &mut Vec<Key>) {
    if !text.contains("KeyValue") {
        return;
    }
    let mut open = None;
    for c in KEY_VALUE.captures_iter(text) {
        if let Some(kind) = c.name("kind") {
            open = c.name("end").is_none().then(|| (c.get(0).map_or(0, |m| m.start()), kind.as_str()));
        } else if let Some((at, kind)) = open {
            let (part, algorithm) = if kind == "RSA" { ("D", alg::rsa(None)) } else { ("X", alg::dsa(None)) };
            if &c["part"] == part {
                out.push(Key::new(at, "XML", Some(algorithm), &format!("{kind}KeyValue with the element {part}")));
                open = None;
            }
        }
    }
}

/// The bytes of base64 text one after the other, line ends between them left
/// out (also as `\n`), so that a reader can stop before a key's value.
struct Decoder<'t> {
    text: std::slice::Iter<'t, u8>,
    bits: u32,
    held: u8,
}

impl<'t> Decoder<'t> {
    fn new(text: &'t str) -> Self {
        Self { text: text.as_bytes().iter(), bits: 0, held: 0 }
    }
}

impl Iterator for Decoder<'_> {
    type Item = u8;

    fn next(&mut self) -> Option<u8> {
        while self.held < 8 {
            let six = match *self.text.next()? {
                c @ b'A'..=b'Z' => c - b'A',
                c @ b'a'..=b'z' => c - b'a' + 26,
                c @ b'0'..=b'9' => c - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                b' ' | b'\t' | b'\r' | b'\n' => continue,
                b'\\' => {
                    self.text.next().filter(|c| b"rn".contains(c))?;
                    continue;
                }
                _ => return None,
            };
            self.bits = self.bits << 6 | u32::from(six);
            self.held += 6;
        }
        self.held -= 8;
        Some((self.bits >> self.held) as u8)
    }
}

const SECRET_NOTE: &str = "base64 text, as in a Kubernetes Secret, a kubeconfig or an .env file";

/// `-----BEGIN ` as base64, for each of the three places it can have in a
/// group of three bytes: a key also follows a certificate, or a line end.
static BASE64_BEGIN: LazyLock<Regex> = LazyLock::new(|| Regex::new("LS0tLS1CRUdJTi|0tLS0tQkVHSU4g|tLS0tLUJFR0lOI").unwrap());

/// PEM text as base64. Of a private key the header is decoded and no more; a
/// block of another kind is decoded and read as in a PEM file.
fn base64_pem(path: &str, text: &str, now: OffsetDateTime, keys: &mut Vec<Key>, public: &mut Vec<(usize, Finding)>, read: &mut Read) {
    let mut found = BASE64_BEGIN.find_iter(text).peekable();
    while let Some(m) = found.next() {
        // From the last group of four characters that starts in the header.
        let from = m.end() - if m.as_str().starts_with('L') { 2 } else { usize::from(m.as_str().ends_with('I')) };
        let end = found.peek().map_or(text.len(), |n| n.start());
        let mut decoder = Decoder::new(&text[from..end]);
        let mut label = Vec::new();
        while label.len() < 160 && !label.ends_with(b"-----") {
            let Some(b) = decoder.next() else { break };
            label.push(b);
        }
        let label = String::from_utf8_lossy(&label).into_owned();
        let label = label.strip_prefix("N ").or_else(|| label.strip_prefix(' ')).unwrap_or(&label);
        let Some(label) = pem_label(label) else {
            // Words about such text, or a pattern for it, hold no data.
            let data = text[from..end].bytes().take_while(|b| b.is_ascii_alphanumeric() || b"+/".contains(b)).count();
            read.unread += usize::from(data > 128);
            read.blocks += usize::from(data > 128);
            continue;
        };
        if let Some(prefix) = label.strip_suffix(" BLOCK").unwrap_or(label).strip_suffix("PRIVATE KEY") {
            let (format, algorithm) = private_key_format(prefix);
            let long = label.len() > super::MAX_LABEL;
            let format = if long { "label too long to show" } else { &format };
            let shown = if long { "... PRIVATE KEY" } else { label };
            let mut key = Key::new(m.start(), &format!("{format}, base64"), algorithm, &format!("base64 of -----BEGIN {shown}-----"));
            key.note = Some(SECRET_NOTE);
            keys.push(key);
        } else if keys.len() + public.len() < MAX_FINDINGS {
            let body: Vec<u8> = decoder.collect();
            let mut pem = format!("-----BEGIN {label}-----{}", String::from_utf8_lossy(&body));
            // The last bytes before a next header can be cut.
            if let Some(at) = pem.find("-----END ") {
                pem.truncate(boundary(&pem, at + "-----END -----".len() + label.len()));
            }
            let block = read_pem_text(path, &pem, now);
            read.unread += block.unread_data;
            read.blocks += block.unread_data;
            public.extend(block.findings.into_iter().map(|f| (m.start(), f.with_note(SECRET_NOTE))));
        } else {
            read.unread += 1;
            read.blocks += 1;
        }
    }
}

/// How a private key or a key store starts when it is DER in base64 without a
/// PEM header (`KEY=MIIEvQIBADAN...`), from the tags before its first value.
fn der_start(run: &str) -> Option<(&'static str, Option<Algorithm>)> {
    // JKS and JCEKS: the magic number and version 1 or 2.
    if run.starts_with("/u3+7QAAAA") {
        return Some(("Java key store (JKS), base64", None));
    }
    if run.starts_with("zs7OzgAAAA") {
        return Some(("Java key store (JCEKS), base64", None));
    }
    let mut b = Decoder::new(run);
    // A sequence's length, in the long form or the short one.
    let length = |b: &mut Decoder| match b.next()? {
        n @ 0..=0x7f => Some(usize::from(n)),
        0x81 => Some(usize::from(b.next()?)),
        0x82 => Some(usize::from(b.next()?) << 8 | usize::from(b.next()?)),
        _ => None,
    };
    let is = |b: &mut Decoder, want: &[u8]| want.iter().all(|w| b.next() == Some(*w));
    if b.next()? != 0x30 {
        return None;
    }
    let whole = length(&mut b)?;
    match b.next()? {
        // `EncryptedPrivateKeyInfo` (RFC 5958): the OIDs of PKCS#5 and PKCS#12.
        0x30 => {
            length(&mut b)?;
            (b.next()? == 0x06).then_some(())?;
            length(&mut b)?;
            is(&mut b, b"\x2a\x86\x48\x86\xf7\x0d\x01").then_some(())?;
            matches!((b.next()?, b.next()?), (5, _) | (12, 1)).then_some(("PKCS#8 (encrypted), base64 without a PEM header", None))
        }
        0x02 => {
            (b.next()? == 1).then_some(())?;
            match (b.next()?, b.next()?) {
                (0 | 1, 0x30) => {
                    length(&mut b)?;
                    (b.next()? == 0x06).then_some(("PKCS#8, base64 without a PEM header", None))
                }
                (1, 0x04) => Some(("SEC1 EC, base64 without a PEM header", Some(alg::ecdsa(None)))),
                // PKCS#1 (nine numbers, five of them half as long) or
                // OpenSSL's DSA form (six): told apart by the lengths.
                (0, 0x02) => {
                    let first = length(&mut b)?;
                    if first < 64 {
                        None
                    } else if whole > 4 * first {
                        Some(("PKCS#1 RSA, base64 without a PEM header", Some(alg::rsa(None))))
                    } else {
                        Some(("DSA, base64 without a PEM header", Some(alg::dsa(None))))
                    }
                }
                (3, 0x30) => Some(("PKCS#12 key store, base64", None)),
                _ => None,
            }
        }
        _ => None,
    }
}

fn base64_der(text: &str, out: &mut Vec<Key>) {
    let bytes = text.as_bytes();
    let of_run = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/');
    let mut at = 0;
    while let Some(start) = bytes[at..].iter().position(of_run).map(|i| at + i) {
        at = start + bytes[start..].iter().position(|b| !of_run(b)).unwrap_or(bytes.len() - start);
        // A line of base64 is 64 or 76 characters, a P-256 key 184.
        if at - start < 60 || !(matches!(bytes[start], b'M') || text[start..].starts_with("/u3+7Q") || text[start..].starts_with("zs7Ozg"))
        {
            continue;
        }
        let Some((format, algorithm)) = der_start(&text[start..at]) else { continue };
        // The body of a PEM block is read, or counted, with its header.
        let before = &bytes[start.saturating_sub(256)..start];
        let last = |mark: &[u8]| before.windows(mark.len()).rposition(|w| w == mark);
        let header = last(b"-----").filter(|&dashes| before.len() - dashes < 64 && last(b"BEGIN") > last(b"END "));
        if header.is_none() {
            out.push(Key::new(start, format, algorithm, "base64 that starts as a private key or a key store does"));
        }
    }
}

/// A private key in one of the binary forms of Windows: a key blob of
/// CryptoAPI (`PRIVATEKEYBLOB`; .NET's strong-name files, `.snk`), and a PVK
/// file, which holds one, encrypted or not. The header gives the algorithm
/// and, where it is not encrypted, the size. A blob of a public key is none.
/// What stands behind the key is counted as not read.
pub(crate) fn read_windows_key(path: &str, bytes: &[u8]) -> Option<Read> {
    let number = |b: &[u8], at: usize| Some(u32::from_le_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?));
    // The algorithm and the length of a blob. `BLOBHEADER`: the type 7,
    // version 2, two bytes of zero, the algorithm.
    let blob = |b: &[u8]| -> Option<(Algorithm, usize)> {
        b.starts_with(&[7, 2, 0, 0]).then_some(())?;
        let size = number(b, 12).filter(|n| (384..=16384).contains(n) && n % 16 == 0)?;
        let part = usize::try_from(size / 16).ok()?;
        match (number(b, 4)?, b.get(8..12)?) {
            // The modulus and `d` in full, and five numbers of half the size.
            (0x2400 | 0xa400, b"RSA2") => Some((alg::rsa(Some(size)), 20 + 9 * part)),
            // `p` and `g`; `q` and `x` of 160 bits, and a seed.
            (0x2200, b"DSS2") => Some((alg::dsa(Some(size)), 16 + 4 * part + 64)),
            _ => None,
        }
    };
    let (format, algorithm, evidence, end) = if bytes.starts_with(&[0x1e, 0xf1, 0xb5, 0xb0, 0, 0, 0, 0]) {
        let length = |at: usize| number(bytes, at).and_then(|n| usize::try_from(n).ok());
        let (salt, key) = (length(16).filter(|n| *n <= 1024)?, length(20)?);
        let inner = bytes.get(24 + salt..)?;
        // Encrypted, only the header of the blob can be read.
        let algorithm = blob(inner).map(|(a, _)| a).or(match number(inner, 4) {
            Some(0x2400 | 0xa400) => Some(alg::rsa(None)),
            Some(0x2200) => Some(alg::dsa(None)),
            _ => None,
        });
        let format = if number(bytes, 12)? == 0 { "PVK" } else { "PVK (encrypted)" };
        (format, algorithm, "PVK file: a private key of Windows", key.saturating_add(24 + salt))
    } else {
        let (algorithm, end) = blob(bytes)?;
        ("MSBLOB", Some(algorithm), "key blob of Windows with a private key", end)
    };
    let more = usize::from(bytes.len() > end);
    let finding = Key::new(0, format, algorithm, evidence).finding(path, 1);
    Some(Read { findings: vec![finding], blocks: 1 + more, unread: more, unread_data: more })
}

/// An OpenPGP packet (RFC 9580 section 4.2): its type, the length of its
/// header and the length of its body.
fn packet(b: &[u8]) -> Option<(u8, usize, usize)> {
    let (&tag, len) = (b.first()?, b.get(1..)?);
    let number = |n: usize| Some(len.get(..n)?.iter().fold(0usize, |l, &x| l << 8 | usize::from(x)));
    match tag {
        0xc0..=0xff => {
            let ty = tag & 0x3f;
            match *len.first()? {
                n @ 0..=191 => Some((ty, 2, usize::from(n))),
                n @ 192..=223 => Some((ty, 3, ((usize::from(n) - 192) << 8) + usize::from(*len.get(1)?) + 192)),
                255 => Some((ty, 6, usize::try_from(u32::from_be_bytes(len.get(1..5)?.try_into().ok()?)).ok()?)),
                // Partial lengths are for data, not for keys.
                _ => None,
            }
        }
        0x80..=0xbf => {
            let n = [1, 2, 4].get(usize::from(tag & 3)).copied()?;
            Some((tag >> 2 & 0x0f, 1 + n, number(n)?))
        }
        _ => None,
    }
}

/// The secret keys in a file of OpenPGP packets (`secring.gpg`, `gpg
/// --export-secret-keys`) or in one of GnuPG's own key files. `None` for any
/// other file, one with public keys only among them. Of a packet its header,
/// the version and the algorithm's number are read.
pub(crate) fn read_openpgp(path: &str, bytes: &[u8]) -> Option<Read> {
    const SECRET_KEY: u8 = 5;
    // A key packet of another form: after a key that was read it counts, and a
    // file that starts with one is something else.
    let unread_from_here = |mut read: Read| {
        read.unread += 1;
        (read.blocks > 0).then_some(read)
    };
    let mut read = Read::default();
    if bytes.starts_with(b"(11:private-key(") || bytes.starts_with(b"(21:protected-private-key(") {
        read.blocks = 1;
        read.findings.push(Key::new(0, "GnuPG", None, "GnuPG key file: a private-key expression").finding(path, 1));
        return Some(read);
    }
    let mut rest = bytes;
    while !rest.is_empty() {
        let next = packet(rest).filter(|(ty, head, len)| *ty != 0 && rest.len() - head >= *len);
        let Some((ty, head, len)) = next else {
            // What follows the packets, or a file of something else.
            read.unread += 1;
            break;
        };
        let body = &rest[head..head + len];
        rest = &rest[head + len..];
        if ty != SECRET_KEY {
            // Any file can start with a byte that is also a packet's: a key
            // file starts with a key.
            if read.blocks == 0 && !matches!(ty, 6 | 10) {
                return None;
            }
            continue;
        }
        // The algorithm follows the time and, before version 4, the validity.
        let number = match body {
            [2 | 3, _, _, _, _, _, _, n, _, ..] | [4..=6, _, _, _, _, n, _, ..] => *n,
            _ => return unread_from_here(read),
        };
        let algorithm = match number {
            1..=3 => Some(alg::rsa(None)),
            17 => Some(alg::dsa(None)),
            18 => Some(alg::ecdh(None)),
            19 => Some(alg::ecdsa(None)),
            22 => Some(alg::eddsa()),
            25 => Some(alg::x25519()),
            26 => Some(alg::x448()),
            27 => Some(alg::ed25519()),
            28 => Some(alg::ed448()),
            16 | 20..=40 => None,
            _ => return unread_from_here(read),
        };
        read.blocks += 1;
        if read.findings.len() < MAX_FINDINGS {
            let evidence = format!("OpenPGP secret-key packet, version {}, {len} bytes", body[0]);
            read.findings.push(Key::new(0, "OpenPGP, binary", algorithm, &evidence).finding(path, 1));
        } else {
            read.unread += 1;
        }
    }
    (read.blocks > 0).then_some(read)
}

#[cfg(test)]
mod tests;
