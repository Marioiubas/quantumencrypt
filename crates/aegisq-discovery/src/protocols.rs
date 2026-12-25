//! Protocol configuration: OpenSSH, nginx, Apache httpd, OpenSSL and OpenVPN.
//! The proposals of an `ipsec.conf` are counted as not analysed, not read.
//!
//! The most important question for harvest-now-decrypt-later is "which key
//! exchanges does this endpoint offer?", so each key-exchange directive
//! becomes a protocol finding that records whether a post-quantum hybrid is
//! offered and whether a classical fallback remains.
//!
//! Lists are read more simply than the servers read them, always so that more
//! is reported:
//! * keywords that choose suites by a property (`HIGH`, `DEFAULT`) name
//!   nothing, because what they stand for depends on the version of OpenSSL;
//! * `!RC4` and `-RC4` take out the suites that say so in their name, but what
//!   `!HIGH` or `!kRSA+AES` takes out stays reported;
//! * `+RC4` only moves suites in OpenSSL, and is reported as offered;
//! * every word of `SSLProtocol TLSv1 TLSv1.2` counts, although httpd may
//!   use only the last one without a sign.

use aegisq_core::algorithm::{self as alg, Algorithm, Primitive, QuantumStatus};
use aegisq_core::finding::redact;
use aegisq_core::untrusted::REDACTED;
use aegisq_core::{AssetKind, Confidence, Finding, Location, ProtocolInfo, Usage};
use lexer::{Statement, Text, Value};
use std::collections::{HashMap, HashSet};

mod lexer;

/// Which configuration dialect a file is, judged by its name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dialect {
    Ssh,
    /// nginx, Apache httpd and OpenSSL `openssl.cnf`-style TLS settings.
    Tls,
}

pub fn dialect_for(file_name: &str, ext: Option<&str>) -> Option<Dialect> {
    let n = file_name.to_ascii_lowercase();
    let ext = ext.map(str::to_ascii_lowercase);
    // `.config`: the files of RHEL's crypto-policies.
    if n.starts_with("sshd_config") || n.starts_with("ssh_config") || n.contains("ssh") && matches!(ext.as_deref(), Some("conf" | "config"))
    {
        return Some(Dialect::Ssh);
    }
    let server = n.contains("nginx") || n.contains("httpd") || n.contains("apache");
    match ext.as_deref() {
        Some("conf" | "cnf" | "cfg" | "vhost" | "include" | "ovpn") => Some(Dialect::Tls),
        Some("config") if server || n.contains("openssl") => Some(Dialect::Tls),
        None if n == "default" || server => Some(Dialect::Tls),
        _ => None,
    }
}

/// [`dialect_for`] with the directories in `path`: `sshd_config` includes
/// `sshd_config.d/*.conf`, whatever the files there are called.
pub fn dialect_for_path(path: &str, ext: Option<&str>) -> Option<Dialect> {
    // `!` is between an archive and the path in it.
    let mut parts = path.rsplit(['/', '\\', '!']);
    let file_name = parts.next().unwrap_or_default();
    for (i, dir) in parts.enumerate() {
        match dir.to_ascii_lowercase().as_str() {
            "sshd_config.d" | "ssh_config.d" => return Some(Dialect::Ssh),
            ".ssh" if i == 0 && file_name.eq_ignore_ascii_case("config") => return Some(Dialect::Ssh),
            // The virtual hosts of nginx and Apache httpd on Debian.
            "sites-enabled" | "sites-available" if i == 0 => return Some(Dialect::Tls),
            _ => {}
        }
    }
    dialect_for(file_name, ext)
}

/// What [`read`] made of a configuration file.
pub struct ConfigScan {
    pub findings: Vec<Finding>,
    /// Which readers had something to read, for the coverage.
    pub kinds: Vec<&'static str>,
    /// How many settings are about the cryptography of TLS or SSH but are not
    /// read, and the line of the first.
    pub unread: Option<(usize, usize)>,
}

/// Read a configuration file of `dialect`. The dialect is a guess by the name:
/// a file with settings of both kinds is read as both.
pub fn read(dialect: Dialect, path: &str, text: &str) -> ConfigScan {
    let text = Text::new(text);
    let ssh = dialect == Dialect::Ssh || text.lines().any(|(_, line)| only_in_ssh(line));
    let mut found = Found::default();
    let mut kinds = Vec::new();
    if ssh {
        kinds.push("config.ssh");
        read_ssh(&mut found, path, &text);
    }
    let before = (found.findings.len(), found.unread.len());
    read_tls(&mut found, path, &text, ssh);
    if dialect == Dialect::Tls || before != (found.findings.len(), found.unread.len()) {
        kinds.push("config.tls");
    }
    found.unread.sort_unstable();
    found.unread.dedup();
    let unread = found.unread.first().map(|at| (found.unread.len(), text.line_no(*at)));
    ConfigScan { findings: found.findings, kinds, unread }
}

/// The findings, and the offsets of the settings that are not read.
#[derive(Default)]
struct Found {
    findings: Vec<Finding>,
    unread: Vec<usize>,
}

fn usage_for(a: &Algorithm) -> Usage {
    match a.primitive {
        Primitive::KeyAgree | Primitive::Kem => Usage::KeyEstablishment,
        Primitive::Signature | Primitive::Pke => Usage::Authentication,
        Primitive::Hash | Primitive::Mac | Primitive::Xof => Usage::Integrity,
        _ => Usage::DataEncryption,
    }
}

/// The excerpts for the findings of one statement.
struct Excerpts<'a> {
    text: &'a Text<'a>,
    statement: usize,
    name: &'a str,
    /// The last one and where it starts: the findings of a line share it,
    /// and masking a long line for each of them would take long. A line that
    /// does not start the statement is shown whole, so for it that is the
    /// start of the line and not the place of the value.
    last: Option<(usize, String)>,
}

impl<'a> Excerpts<'a> {
    fn new(d: &Directive<'a>) -> Self {
        Excerpts { text: d.text, statement: d.at, name: d.name, last: None }
    }

    /// `f` with the line of byte `at` as its evidence: from the statement on,
    /// when that is on the same line.
    fn add(&mut self, mut f: Finding, at: usize) -> Finding {
        let shown = if self.text.line_no(at) == self.text.line_no(self.statement) { self.statement } else { self.text.line_start(at) };
        if let Some((_, excerpt)) = self.last.as_ref().filter(|(start, _)| *start == shown) {
            f.evidence.clone_from(excerpt);
            return f;
        }
        let f = match self.text.line_at(shown) {
            (_, column) if column > 0 && shown == self.statement && !self.text.may_mask() => f.with_evidence(self.name),
            (line, column) if column > 0 && shown == self.statement => f.with_evidence_from(line, column),
            (line, _) => f.with_evidence(line),
        };
        self.last = Some((shown, f.evidence.clone()));
        f
    }
}

fn loc(path: &str, text: &Text, at: usize) -> Location {
    Location { path: path.to_string(), line: Some(text.line_no(at)) }
}

/// Where a configuration list came from.
struct Directive<'a> {
    path: &'a str,
    text: &'a Text<'a>,
    /// Where it starts.
    at: usize,
    protocol: &'a str,
    name: &'a str,
    /// The list negotiates key exchange (groups / KexAlgorithms).
    key_exchange: bool,
    /// The list has cipher suites: RSA without another key exchange in the
    /// same suite encrypts the key (RFC 5246 section 7.4.7.1).
    suites: bool,
    detector: &'a str,
    /// How the list relates to defaults that are not in the file.
    defaults: Option<&'static str>,
}

const APPENDED: &str = "list is appended to the implementation defaults, which are not visible here";
const PREPENDED: &str = "list is put before the implementation defaults, which are not visible here";
const BUILT_IN: &str = "DEFAULT is read as the built-in list of OpenSSL 3.5; other versions have another list or do not know the word";
const ASSUMED: &str = "a name in the list is not known to be post-quantum, so it is counted as a classical key exchange";
const ALL_VERSIONS: &str = "`all` also stands for SSLv3 when OpenSSL was built with it";
const NO_MINIMUM: &str = "without a minimum, the oldest version that the TLS library was built with is accepted";
const NO_LEVEL: &str =
    "`@SECLEVEL=0` turns off the lower limits of OpenSSL for key sizes, digests and suites, so what is accepted is not known here";
const REMOVED: &str = "list is removed from the implementation defaults, which are not visible here";

/// The names for a note, without what could be a secret, and only a few.
fn quoted(names: &[&str]) -> String {
    let shown = |i: usize| {
        // `password` and then the password, in a comment that was read as a
        // part of the list.
        let pair = i.checked_sub(1).map(|before| format!("{}=\"{}\"", names[before], names[i]));
        match pair {
            Some(p) if redact(&p) != p => REDACTED.to_string(),
            _ => redact(names[i]),
        }
    };
    let mut s = (0..names.len().min(5)).map(|i| format!("`{}`", shown(i))).collect::<Vec<_>>().join(", ");
    if names.len() > 5 {
        s.push_str(&format!(" and {} more", names.len() - 5));
    }
    s
}

/// Emit one algorithm finding per value and use that `read` identifies, one of
/// status `unknown` for those it does not, and a protocol finding for
/// key-exchange directives. Each value comes with its offset in the text.
fn emit_list(out: &mut Vec<Finding>, d: &Directive, values: &[(String, usize)], read: impl Fn(&str) -> Vec<Algorithm>) {
    let Directive { path, text, at: statement, protocol, name: directive, key_exchange, suites, detector, defaults } = *d;
    // These lists name signature algorithms, not key types: `ssh-rsa` is RSA
    // with SHA-1 (RFC 8332), which it is not as the type of a key.
    let signature =
        ["HostKeyAlgorithms", "PubkeyAcceptedAlgorithms", "CASignatureAlgorithms", "HostbasedAcceptedAlgorithms"].contains(&directive);
    let rsa_signatures = {
        let offered = |name: &str| signature && values.iter().any(|(v, _)| v.split("-cert-").next() == Some(name));
        let names = [("ssh-rsa", "SHA-1"), ("rsa-sha2-256", "SHA-256"), ("rsa-sha2-512", "SHA-512")];
        names.iter().filter(|(name, _)| offered(name)).map(|(name, hash)| format!("{name} ({hash})")).collect::<Vec<_>>().join(", ")
    };
    let mut excerpts = Excerpts::new(d);
    let mut seen_pq = false;
    let mut pq_offered = false;
    let mut classical_offered = false;
    // A key exchange that is not known to be post-quantum.
    let mut unknown_offered = false;
    let mut seen = HashSet::new();
    let mut unread = Vec::new();
    for (v, at) in values {
        let found = read(v);
        if found.is_empty() {
            unread.push((v.as_str(), *at));
        }
        let agrees = found.iter().any(|a| matches!(a.primitive, Primitive::KeyAgree | Primitive::Kem));
        unknown_offered |= found.is_empty() || found.iter().any(|a| a.status == QuantumStatus::Unknown);
        for a in found {
            let safe = a.status.is_pq_safe();
            // RSA encrypts the key in an SSH exchange too (RFC 4432).
            let establishes = a.primitive == Primitive::Pke && (key_exchange || suites && !agrees);
            if key_exchange && (establishes || matches!(a.primitive, Primitive::KeyAgree | Primitive::Kem)) {
                pq_offered |= safe;
                // Today's peers do not know a draft hybrid and use its
                // classical fallback.
                classical_offered |= a.is_shor_breakable() || a.family == alg::Family::HybridKem && !safe;
            }
            let fallback = seen_pq && !safe;
            seen_pq |= safe && key_exchange;
            let usage = if establishes { Usage::KeyEstablishment } else { usage_for(&a) };
            if !seen.insert((a.name.clone(), usage)) {
                continue;
            }
            let rsa = a.family == alg::Family::Rsa;
            let f = Finding::new(AssetKind::Algorithm, Some(a), usage, loc(path, text, *at), detector);
            let mut f = excerpts.add(f, *at);
            f.fallback = fallback;
            if rsa && !rsa_signatures.is_empty() {
                f = f.with_note(format!("RSA signatures listed: {rsa_signatures}"));
            }
            out.push(f);
        }
    }
    if let Some(&(_, at)) = unread.first() {
        let names: Vec<&str> = unread.iter().map(|(v, _)| *v).collect();
        let f = Finding::new(AssetKind::Algorithm, Some(alg::unrecognised_name()), Usage::Unknown, loc(path, text, at), detector);
        out.push(excerpts.add(f, at).with_note(format!("not classified, so what they offer is unknown: {}", quoted(&names))));
    }
    if key_exchange {
        // Beside a hybrid, what is not known must not read as "only hybrids".
        let assumed = pq_offered && !classical_offered && unknown_offered;
        let f = Finding::new(
            AssetKind::Protocol(ProtocolInfo {
                protocol: protocol.into(),
                directive: directive.into(),
                offered: values
                    .iter()
                    .enumerate()
                    .map(|(i, (v, _))| if i == 0 && defaults == Some(APPENDED) { format!("+{v}") } else { v.clone() })
                    .collect(),
                pq_offered,
                classical_offered: classical_offered || assumed,
                weak_versions: vec![],
            }),
            None,
            Usage::KeyEstablishment,
            loc(path, text, statement),
            detector,
        );
        let mut f = excerpts.add(f, statement);
        for note in defaults.into_iter().chain(assumed.then_some(ASSUMED)) {
            f = f.with_note(note);
        }
        out.push(f);
    }
}

/// A finding for versions of a protocol that are broken.
fn emit_versions(out: &mut Vec<Finding>, d: &Directive, offered: Vec<String>, weak: Vec<String>) {
    if weak.is_empty() {
        return;
    }
    let f = Finding::new(
        AssetKind::Protocol(ProtocolInfo {
            protocol: d.protocol.into(),
            directive: d.name.into(),
            offered,
            pq_offered: false,
            classical_offered: false,
            weak_versions: weak,
        }),
        None,
        Usage::KeyEstablishment,
        loc(d.path, d.text, d.at),
        d.detector,
    );
    let f = Excerpts::new(d).add(f, d.at);
    out.push(if let Some(note) = d.defaults { f.with_note(note) } else { f });
}

/// Parse an OpenSSH `sshd_config` / `ssh_config`.
pub fn scan_ssh(path: &str, text: &str) -> Vec<Finding> {
    let mut found = Found::default();
    read_ssh(&mut found, path, &Text::new(text));
    found.findings
}

/// The keyword of a line in lower case, and its arguments without a comment.
fn ssh_setting(line: &str) -> (String, &str) {
    let line = line.trim();
    if line.starts_with('#') {
        return (String::new(), "");
    }
    let end = line.find(|c: char| c.is_whitespace() || c == '=').unwrap_or(line.len());
    let value = line[end..].trim_start().trim_start_matches('=').trim_start();
    let comment = value.char_indices().find(|(i, c)| *c == '#' && value[..*i].ends_with(char::is_whitespace));
    (line[..end].to_ascii_lowercase(), value[..comment.map_or(value.len(), |(i, _)| i)].trim())
}

/// The list that a keyword sets, by its present name, and whether it is the
/// one of key exchanges.
fn ssh_list(key: &str) -> Option<(&'static str, bool)> {
    Some(match key {
        "kexalgorithms" => ("KexAlgorithms", true),
        "gssapikexalgorithms" => ("GSSAPIKexAlgorithms", true),
        "hostkeyalgorithms" => ("HostKeyAlgorithms", false),
        "pubkeyacceptedalgorithms" | "pubkeyacceptedkeytypes" => ("PubkeyAcceptedAlgorithms", false),
        "casignaturealgorithms" => ("CASignatureAlgorithms", false),
        "hostbasedacceptedalgorithms" | "hostbasedacceptedkeytypes" | "hostbasedkeytypes" => ("HostbasedAcceptedAlgorithms", false),
        "ciphers" => ("Ciphers", false),
        // The cipher of SSH protocol 1.
        "cipher" => ("Cipher", false),
        "macs" => ("MACs", false),
        "fingerprinthash" => ("FingerprintHash", false),
        _ => return None,
    })
}

/// Whether a line is in no other configuration that is read here. `Cipher` is
/// also OpenVPN's, and `ciphers = ...` stunnel's.
fn only_in_ssh(line: &str) -> bool {
    let key = ssh_setting(line).0;
    let assigned = || line.trim_start()[key.len()..].trim_start().starts_with('=');
    key != "cipher" && ssh_list(&key).is_some() && (key != "ciphers" || !assigned())
}

fn read_ssh(found: &mut Found, path: &str, text: &Text) {
    for (start, raw) in text.lines() {
        let (key, value) = ssh_setting(raw);
        let at = start + raw.len() - raw.trim_start().len();
        let mut d = Directive {
            path,
            text,
            at,
            protocol: "ssh",
            name: "Protocol",
            key_exchange: false,
            suites: false,
            detector: "config.ssh",
            defaults: None,
        };
        let value = value.trim_matches('"');
        let Some((directive, kex)) = ssh_list(&key) else {
            match key.as_str() {
                "protocol" if value.split(',').any(|v| v.trim() == "1") => {
                    let offered = value.split(',').map(|v| v.trim().to_string()).collect();
                    emit_versions(&mut found.findings, &d, offered, vec!["SSHv1".to_string()]);
                }
                "requiredrsasize" => match value.parse() {
                    // Less than 112 bits of strength (SP 800-131A Rev. 2).
                    Ok(bits @ 1..2048) => {
                        d.name = "RequiredRSASize";
                        emit_list(&mut found.findings, &d, &[(value.to_string(), at)], |_| vec![alg::rsa(Some(bits))]);
                    }
                    Ok(_) => {}
                    Err(_) => found.unread.push(at),
                },
                "gssapikeyexchange" if !value.eq_ignore_ascii_case("no") => found.unread.push(at),
                _ if !key.contains("ssl")
                    && !key.contains("tls")
                    && ["algorithm", "cipher", "keytypes", "kex", "crypto_policy", "crypto-policy"].iter().any(|w| key.contains(w)) =>
                {
                    found.unread.push(at)
                }
                _ => {}
            }
            continue;
        };
        // The first character says what the list does to the defaults
        // (sshd_config(5)); a `-` removes every name in it, so none of them
        // is offered here.
        let (list, defaults) = match value.as_bytes().first() {
            Some(b'-') => ("", Some(REMOVED)),
            Some(b'+') => (&value[1..], Some(APPENDED)),
            Some(b'^') => (&value[1..], Some(PREPENDED)),
            _ => (value, None),
        };
        let values: Vec<(String, usize)> =
            list.split(|c: char| c == ',' || c.is_whitespace()).filter(|v| !v.is_empty()).map(|v| (v.to_string(), at)).collect();
        (d.name, d.key_exchange, d.defaults) = (directive, kex, defaults);
        emit_list(&mut found.findings, &d, &values, ssh_name(directive));
    }
}

/// How a name in the list `directive` of SSH reads.
fn ssh_name(directive: &str) -> impl Fn(&str) -> Vec<Algorithm> + '_ {
    move |name| match name {
        "none" if directive == "Ciphers" => vec![alg::no_encryption()],
        _ => alg::identify_all(name),
    }
}

/// The findings of name lists that a peer sent (RFC 4253 section 7.1).
///
/// `lists` pairs the directive of `sshd_config` that a list belongs to
/// (`KexAlgorithms`, `HostKeyAlgorithms`, `Ciphers`, `MACs`) with its names.
/// Nothing in a name is syntax here: the peer chooses it, and a leading `-`
/// that a configuration file reads as "remove this list" would hide the
/// names after it.
pub fn scan_ssh_offer(path: &str, lists: &[(&str, Vec<String>)]) -> Vec<Finding> {
    let mut out = Vec::new();
    for (i, (directive, names)) in lists.iter().filter(|(_, names)| !names.is_empty()).enumerate() {
        let line = format!("{directive} {}", names.join(","));
        let d = Directive {
            path,
            text: &Text::line(&line, i + 1),
            at: 0,
            protocol: "ssh",
            name: directive,
            key_exchange: *directive == "KexAlgorithms",
            suites: false,
            detector: "config.ssh",
            defaults: None,
        };
        // The sign in front of a name is no part of any algorithm's name.
        let read = ssh_name(directive);
        let names: Vec<(String, usize)> = names.iter().map(|n| (n.clone(), 0)).collect();
        emit_list(&mut out, &d, &names, |name| read(name.trim_start_matches(['-', '+', '^', '='])));
    }
    out
}

const WEAK_TLS: &[(&str, &str)] =
    &[("sslv2", "SSLv2"), ("sslv3", "SSLv3"), ("tlsv1", "TLSv1.0"), ("tlsv1.0", "TLSv1.0"), ("tlsv1.1", "TLSv1.1"), ("dtlsv1", "DTLSv1.0")];

/// The broken versions that a list leaves on. In the lists of Apache and
/// OpenSSL `-TLSv1` takes a version away, `+TLSv1` or `TLSv1` adds it, and
/// `all` is every version.
fn weak_versions(tokens: &[&str]) -> Vec<String> {
    let mut on: Vec<&str> = Vec::new();
    for t in tokens {
        let t = t.trim_matches(';').to_ascii_lowercase();
        let name = t.trim_start_matches(['+', '-', '!']);
        let named: Vec<&str> = if name == "all" {
            vec!["SSLv3", "TLSv1.0", "TLSv1.1"]
        } else {
            WEAK_TLS.iter().filter(|(k, _)| *k == name).map(|(_, v)| *v).collect()
        };
        on.retain(|v| !named.contains(v));
        if !t.starts_with(['-', '!']) {
            on.extend(named);
        }
    }
    on.into_iter().map(String::from).collect()
}

/// The keywords of a cipher list whose suites have it in their name, by the
/// spelling of OpenSSL: `RC4` for `RC4-SHA`.
fn keywords_of(suite: &str) -> Vec<&'static str> {
    let parts: Vec<&str> = suite.split('-').collect();
    let (first, last) = (parts[0], parts[parts.len() - 1]);
    if parts.len() < 2 {
        return Vec::new();
    }
    let has = |w: &str| parts.contains(&w);
    let all = [
        ("RC4", has("RC4")),
        ("RC2", has("RC2")),
        ("IDEA", has("IDEA")),
        ("SEED", has("SEED")),
        ("3DES", has("CBC3")),
        ("DES", has("DES") && !has("CBC3")),
        ("MD5", last == "MD5"),
        ("NULL", has("NULL")),
        ("eNULL", has("NULL")),
        ("aNULL", matches!(first, "ADH" | "AECDH")),
        ("ADH", first == "ADH"),
        ("AECDH", first == "AECDH"),
        ("EXP", first == "EXP"),
        ("EXPORT", first == "EXP"),
    ];
    all.into_iter().filter(|(_, is)| *is).map(|(w, _)| w).collect()
}

/// What an OpenSSL cipher list offers.
pub(crate) struct CipherList<'a> {
    /// The entries that are left, without their sign, each with its place.
    pub offered: Vec<(&'a str, usize)>,
    /// Where `@SECLEVEL=0` is, with which every size of key and every digest is
    /// accepted (SSL_CTX_set_security_level(3)).
    pub no_level: Option<usize>,
}

/// Read the `entries` of a cipher list (openssl-ciphers(1), "CIPHER LIST
/// FORMAT"): `!RC4` takes suites out for good and `-RC4` those before it.
pub(crate) fn cipher_list<'a>(entries: impl Iterator<Item = (&'a str, usize)>) -> CipherList<'a> {
    let mut no_level = None;
    let mut listed: Vec<(&str, usize)> = Vec::new();
    // Up to which entry a word takes suites out.
    let mut out: HashMap<&str, usize> = HashMap::new();
    for (entry, at) in entries {
        // `DEFAULT@SECLEVEL=0`
        let (name, command) = entry.split_once('@').unwrap_or((entry, ""));
        if command.split_once('=').is_some_and(|(k, v)| k.eq_ignore_ascii_case("SECLEVEL") && v == "0") {
            no_level.get_or_insert(at);
        }
        if let Some(name) = name.strip_prefix('!') {
            out.insert(name, usize::MAX);
        } else if let Some(name) = name.strip_prefix('-') {
            let end = out.entry(name).or_default();
            *end = (*end).max(listed.len());
        } else {
            listed.push((name.trim_start_matches('+'), at));
        }
    }
    let is_out = |i: usize, word: &str| out.get(word).is_some_and(|end| i < *end);
    let offered = listed.iter().enumerate().filter(|(i, (name, _))| {
        // `kRSA+RC4` are the suites with both.
        !name.is_empty() && !is_out(*i, name) && !name.split('+').any(|w| is_out(*i, w) || keywords_of(w).iter().any(|k| is_out(*i, k)))
    });
    CipherList { offered: offered.map(|(_, e)| *e).collect(), no_level }
}

/// What one entry of an OpenSSL cipher list offers: a suite, or a keyword that
/// selects suites (openssl-ciphers(1), "CIPHER STRINGS").
pub(crate) fn cipher_list_entry(entry: &str) -> Vec<Algorithm> {
    match entry.to_ascii_lowercase().as_str() {
        // Suites without authentication, which use DH or ECDH.
        "anull" => return vec![alg::dh(None), alg::ecdh(None)],
        "enull" | "null" => return vec![alg::no_encryption()],
        _ => {}
    }
    let mut found = alg::identify_suite(entry);
    // TLS has ChaCha20 only with Poly1305 (RFC 7905).
    for a in found.iter_mut().filter(|a| a.name == "ChaCha20") {
        *a = alg::chacha20_poly1305();
    }
    if entry.contains(['-', '_']) {
        return found;
    }
    // `SHA256` selects the suites with that MAC, not the digest.
    found.into_iter().filter(|a| a.primitive != Primitive::Hash).collect()
}

/// What a TLS setting configures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tls {
    /// The versions that are on.
    Versions,
    /// The lowest or the highest version.
    Bound,
    Ciphers,
    Groups,
    Signatures,
    /// The file with the finite-field group of DHE.
    DhParameters,
    /// A command of OpenSSL's SSL_CONF_cmd(3) and its value.
    Command,
    /// The digest that `openssl req`, `ca` and `ts` sign with.
    Digest,
    /// The size of the RSA keys that `openssl req` makes.
    KeySize,
    /// The ciphers of an OpenVPN tunnel.
    TunnelCiphers,
    /// The digest of OpenVPN's HMAC.
    TunnelMac,
}

/// The TLS settings of nginx, without the module in front.
const NGINX: &[(&str, Tls)] = &[
    ("ssl_protocols", Tls::Versions),
    ("ssl_ciphers", Tls::Ciphers),
    ("ssl_ecdh_curve", Tls::Groups),
    ("ssl_dhparam", Tls::DhParameters),
    ("ssl_conf_command", Tls::Command),
    ("js_fetch_protocols", Tls::Versions),
    ("js_fetch_ciphers", Tls::Ciphers),
];

/// Those of Apache's mod_ssl.
const APACHE: &[(&str, Tls)] = &[
    ("sslprotocol", Tls::Versions),
    ("sslproxyprotocol", Tls::Versions),
    ("sslciphersuite", Tls::Ciphers),
    ("sslproxyciphersuite", Tls::Ciphers),
    ("sslopensslconfcmd", Tls::Command),
];

/// The commands of SSL_CONF_cmd(3), which are also the keys of `openssl.cnf`.
const OPENSSL: &[(&str, Tls)] = &[
    ("minprotocol", Tls::Bound),
    ("maxprotocol", Tls::Bound),
    ("protocol", Tls::Versions),
    ("cipherstring", Tls::Ciphers),
    ("ciphersuites", Tls::Ciphers),
    ("groups", Tls::Groups),
    ("curves", Tls::Groups),
    ("ecdhparameters", Tls::Groups),
    ("signaturealgorithms", Tls::Signatures),
    ("clientsignaturealgorithms", Tls::Signatures),
    ("dhparameters", Tls::DhParameters),
];

/// The settings of the `openssl` commands in `openssl.cnf`: openssl-req(1),
/// openssl-ca(1) and openssl-ts(1).
const OPENSSL_APPS: &[(&str, Tls)] = &[
    ("default_md", Tls::Digest),
    ("default_bits", Tls::KeySize),
    ("signer_digest", Tls::Digest),
    ("ess_cert_id_alg", Tls::Digest),
    ("digests", Tls::Digest),
];

/// The settings of OpenVPN for the data channel. Those of its TLS channel
/// (`tls-cipher`) are counted as not read.
const OPENVPN: &[(&str, Tls)] = &[
    ("cipher", Tls::TunnelCiphers),
    ("data-ciphers", Tls::TunnelCiphers),
    ("data-ciphers-fallback", Tls::TunnelCiphers),
    ("ncp-ciphers", Tls::TunnelCiphers),
    ("auth", Tls::TunnelMac),
];

/// The setting of OpenVPN in a line. The words are common, so there must be
/// one value, and `auth` needs the name of a digest.
fn openvpn_setting(line: &str) -> Option<Tls> {
    let mut words = line.split_whitespace().take_while(|w| !w.starts_with(['#', ';']));
    let (key, value, more) = (words.next()?, words.next()?, words.next());
    let kind = lookup(OPENVPN, &key.to_ascii_lowercase()).filter(|_| more.is_none() && !value.starts_with('='))?;
    let digest = || value.eq_ignore_ascii_case("none") || alg::identify_all(value).iter().any(|a| a.primitive == Primitive::Hash);
    (kind == Tls::TunnelCiphers || digest()).then_some(kind)
}

/// Whether a `key = value` line names the algorithms of IPsec: `ike=` of
/// `ipsec.conf`, `proposals =` of `swanctl.conf`. They are not read.
fn ipsec_proposal(key: &str, value: &str) -> bool {
    let keys = ["ike", "esp", "ah", "phase2alg", "proposals", "esp_proposals", "ah_proposals"];
    keys.contains(&key) && value.contains(|c: char| c.is_ascii_alphanumeric()) && !value.contains('/')
}

/// Whether a line opens a section of `swanctl.conf` and has such a setting
/// behind the bracket: `a { proposals = 3des-md5-modp768 }`.
fn ipsec_section(line: &str) -> bool {
    line.split(['{', '}', ';']).skip(1).any(|part| {
        let part = part.trim_start();
        !part.starts_with('#') && part.split_once('=').is_some_and(|(k, v)| ipsec_proposal(k.trim().to_ascii_lowercase().as_str(), v))
    })
}

/// The commands that choose no algorithm.
const OTHER_COMMANDS: &[&str] = &[
    "options",
    "certificate",
    "privatekey",
    "chaincafile",
    "chaincapath",
    "verifycafile",
    "verifycapath",
    "verifymode",
    "requestcafile",
    "clientcafile",
    "clientcapath",
    "serverinfofile",
    "recordpadding",
    "numtickets",
];

fn lookup(table: &[(&str, Tls)], key: &str) -> Option<Tls> {
    table.iter().find(|(k, _)| *k == key).map(|(_, kind)| *kind)
}

/// The name of a setting in a finding: in lower case, but for two that would
/// be masked as random text.
fn shown(key: &str) -> &str {
    match key {
        "sslproxyprotocol" => "SSLProxyProtocol",
        "sslproxyciphersuite" => "SSLProxyCipherSuite",
        _ => key,
    }
}

fn nginx_setting(key: &str) -> Option<Tls> {
    let modules = ["proxy_", "grpc_", "uwsgi_", "zone_sync_"];
    lookup(NGINX, modules.iter().find_map(|m| key.strip_prefix(m)).unwrap_or(key))
}

/// A `key = value` line: a command of OpenSSL, which can have a prefix up to a
/// dot (config(5)), or a setting that another program calls as nginx or
/// Apache does (`ssl_ciphers = '...'` of PostgreSQL).
fn ini_setting(key: &str, assigned: bool) -> Option<Tls> {
    // stunnel
    if key == "ciphers" && assigned {
        return Some(Tls::Ciphers);
    }
    if let Some(kind) = lookup(OPENSSL_APPS, key).filter(|_| assigned) {
        return Some(kind);
    }
    let command = lookup(OPENSSL, key.rsplit('.').next().unwrap_or(key));
    command.or_else(|| assigned.then(|| nginx_setting(key).or_else(|| lookup(APACHE, key))).flatten())
}

/// Whether a key that is not read is about the versions, ciphers or key
/// exchange of TLS: a setting of another server, or a new one.
fn about_tls(key: &str) -> bool {
    let is_key = key.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
    if !is_key || key.contains("_with_") {
        return false;
    }
    if key.starts_with("ssl-default-") {
        return true;
    }
    let k = key.replace(['_', '-', '.'], "");
    // These choose an order, or say where something is.
    if ["prefer", "honor", "cache", "log"].iter().any(|w| k.contains(w)) {
        return false;
    }
    let tls = ["ssl", "tls", "nsscipher", "nssprotocol"].iter().any(|w| k.contains(w));
    let choice = [
        "cipher",
        "protocol",
        "curve",
        "ecdh",
        "dhparam",
        "dhfile",
        "group",
        "kex",
        "sigalg",
        "signaturealg",
        "minver",
        "maxver",
        "version",
        "priorit",
        "confcmd",
        "confcommand",
        "policy",
    ];
    tls && choice.iter().any(|w| k.contains(w))
}

/// HAProxy sets versions and ciphers among the words of a `bind` or `server`
/// line.
fn haproxy_tls(line: &str) -> bool {
    let mut words = line.split_whitespace();
    if !matches!(words.next(), Some("bind" | "server" | "default-server" | "server-template")) {
        return false;
    }
    let (mut ssl, mut choice) = (false, false);
    for w in words {
        ssl |= w == "ssl";
        choice |= ["ciphers", "ciphersuites", "curves", "ecdhe", "sigalgs", "client-sigalgs", "ssl-min-ver", "ssl-max-ver"].contains(&w)
            || w.starts_with("force-sslv")
            || w.starts_with("force-tlsv");
    }
    ssl && choice
}

/// Whether a value has a part that is filled in elsewhere.
fn is_template(value: &str) -> bool {
    value.contains(['$', '{', '%', '<'])
}

/// Parse TLS settings from nginx, Apache httpd and `openssl.cnf`.
pub fn scan_tls(path: &str, text: &str) -> Vec<Finding> {
    let mut found = Found::default();
    read_tls(&mut found, path, &Text::new(text), false);
    found.findings
}

/// The settings of all three syntaxes. Which one a file has cannot be told by
/// its name, and their settings have different names, so each reader takes
/// its own. In a file `with_ssh` settings `Ciphers` and `Protocol` are SSH's.
fn read_tls(found: &mut Found, path: &str, text: &Text, with_ssh: bool) {
    let whole = text.whole();
    let known = |key: &str| nginx_setting(key).is_some();
    let mut settings: Vec<(Tls, Statement)> = Vec::new();
    for s in lexer::nginx(whole, |k| known(k) || about_tls(k), known) {
        match nginx_setting(&s.key) {
            // `ssl_ciphers = ...` is no nginx: the third reader has it.
            Some(_) if s.args.first().is_some_and(|a| a.text.starts_with('=')) => {}
            Some(kind) => settings.push((kind, s)),
            None => found.unread.push(s.at),
        }
    }
    for s in lexer::apache(text, |k| lookup(APACHE, k).is_some()) {
        if let Some(kind) = lookup(APACHE, &s.key).filter(|_| !s.args.first().is_some_and(|a| a.text.starts_with('='))) {
            settings.push((kind, s));
        }
    }
    let of_ssh = |key: &str| with_ssh && matches!(key, "ciphers" | "protocol");
    for s in lexer::ini(text, |k, assigned| !of_ssh(k) && ini_setting(k, assigned).is_some()) {
        // Both spellings of the separator were wanted, so one of them fits.
        if let Some(kind) = ini_setting(&s.key, true) {
            settings.push((kind, s));
        }
    }
    for (start, line) in text.lines() {
        let body = line.trim_start();
        let end = body.find(|c: char| c.is_whitespace() || c == '=').unwrap_or(body.len());
        let key = body[..end].to_ascii_lowercase();
        let assigned = body[end..].trim_start().starts_with('=');
        let is_read =
            known(&key) || lookup(APACHE, &key).is_some() || ini_setting(&key, assigned).is_some() || with_ssh && ssh_list(&key).is_some();
        let at = start + line.len() - body.len();
        if !is_read && about_tls(&key)
            || haproxy_tls(body)
            || !body.starts_with(['#', ';', '/']) && ipsec_section(body)
            || assigned && ipsec_proposal(&key, body[end..].trim_start_matches([' ', '\t', '=']))
        {
            found.unread.push(at);
        }
        // `Cipher` is SSH's in a file of SSH.
        if let Some(kind) = openvpn_setting(body).filter(|_| !with_ssh) {
            let mut args = Vec::new();
            if let Some(value) = body[end..].split_whitespace().next() {
                let from = at + value.as_ptr() as usize - body.as_ptr() as usize;
                let mut v = Value::default();
                value.char_indices().for_each(|(i, c)| v.push(c, from + i));
                args.push(v);
            }
            settings.push((kind, Statement { key, at, args, opens: false }));
        }
    }
    settings.sort_by_key(|(_, s)| s.at);

    let mut first_tls = None;
    let mut saw_groups = false;
    for (kind, s) in &settings {
        let mut setting = Setting { path, text, key: shown(&s.key).to_string(), at: s.at, args: &s.args };
        if s.opens {
            // The value goes on in a template.
            found.unread.push(s.at);
        }
        let mut kind = *kind;
        if kind == Tls::Command {
            // Its two words are one argument when the line was a `key = value`.
            let words: Vec<(&str, usize)> = s.args.iter().flat_map(|a| a.split(char::is_whitespace)).collect();
            let Some((command, _)) = words.first() else { continue };
            let command = command.trim_start_matches('-').to_ascii_lowercase();
            match lookup(OPENSSL, &command) {
                Some(k) => kind = k,
                None if OTHER_COMMANDS.contains(&command.as_str()) => continue,
                None => {
                    found.unread.push(s.at);
                    continue;
                }
            }
            if kind != Tls::Groups {
                setting.key = format!("{} {command}", shown(&s.key));
            }
            // The command is the first word, alone or in one argument.
            let args = without_first_word(&s.args);
            setting.args = &args;
            read_setting(found, &setting, kind, &mut first_tls, &mut saw_groups);
        } else {
            read_setting(found, &setting, kind, &mut first_tls, &mut saw_groups);
        }
    }
    if let (Some(first), false) = (first_tls, saw_groups) {
        found.findings.push(
            Finding::new(
                AssetKind::Protocol(ProtocolInfo {
                    protocol: "tls".into(),
                    directive: "groups (not configured)".into(),
                    offered: vec![],
                    pq_offered: false,
                    classical_offered: false,
                    weak_versions: vec![],
                }),
                None,
                Usage::KeyEstablishment,
                loc(path, text, first),
                "config.tls.groups-default",
            )
            .with_confidence(Confidence::Low)
            .with_evidence("TLS is configured but key-exchange groups are left to library defaults")
            .with_note("effective groups depend on the TLS library version: OpenSSL 3.5+ prefers X25519MLKEM768 by default, older releases are classical-only; confirm with a live handshake"),
        );
    }
}

fn without_first_word(args: &[Value]) -> Vec<Value> {
    let Some(first) = args.first() else { return Vec::new() };
    let mut rest = Value::default();
    let after = first
        .text
        .trim_start()
        .find(char::is_whitespace)
        .map_or(first.text.len(), |n| n + first.text.len() - first.text.trim_start().len());
    for (i, c) in first.text[after..].char_indices() {
        rest.push(c, first.at(after + i));
    }
    std::iter::once(rest).filter(|v| !v.text.trim().is_empty()).chain(args[1..].iter().cloned()).collect()
}

/// A setting with its value.
struct Setting<'a> {
    path: &'a str,
    text: &'a Text<'a>,
    key: String,
    at: usize,
    args: &'a [Value],
}

impl Setting<'_> {
    /// The parts of all arguments, each with its offset.
    fn parts(&self, separators: &'static [char]) -> Vec<(String, usize)> {
        let separator = move |c: char| c.is_whitespace() || separators.contains(&c);
        self.args.iter().flat_map(|a| a.split(separator).map(|(p, at)| (p.to_string(), at))).collect()
    }
}

fn read_setting(found: &mut Found, s: &Setting, kind: Tls, first_tls: &mut Option<usize>, saw_groups: &mut bool) {
    let mut d = Directive {
        path: s.path,
        text: s.text,
        at: s.at,
        protocol: "tls",
        name: &s.key,
        key_exchange: false,
        suites: false,
        detector: "config.tls.version",
        defaults: None,
    };
    let out = &mut found.findings;
    match kind {
        Tls::Versions | Tls::Bound => {
            let words = s.parts(&[',']);
            let tokens: Vec<&str> = words.iter().map(|(w, _)| w.as_str()).collect();
            let weak = if kind == Tls::Versions {
                let all = |t: &&str| t.trim_start_matches('+').eq_ignore_ascii_case("all");
                // `Protocol` is a common word: only with a version is it TLS.
                let version = |t: &&str| {
                    let t = t.trim_start_matches(['+', '-', '!']).to_ascii_lowercase();
                    ["sslv", "tlsv", "dtlsv"].iter().any(|v| t.starts_with(v))
                };
                if s.key.rsplit('.').next() == Some("protocol") && !tokens.iter().any(version) {
                    return;
                }
                let weak = weak_versions(&tokens);
                if tokens.iter().any(all) && weak.iter().any(|v| v == "SSLv3") {
                    d.defaults = Some(ALL_VERSIONS);
                }
                weak
            } else {
                // `MinProtocol = TLSv1` is TLS 1.0 and above.
                let first = tokens.first().copied().unwrap_or_default();
                if s.key.ends_with("minprotocol") && (first.eq_ignore_ascii_case("none") || first == "0") {
                    d.defaults = Some(NO_MINIMUM);
                    vec!["SSLv3".to_string()]
                } else {
                    weak_versions(&tokens[..tokens.len().min(1)])
                }
            };
            first_tls.get_or_insert(s.at);
            if tokens.iter().any(|t| is_template(t)) {
                found.unread.push(s.at);
            }
            emit_versions(out, &d, words.iter().map(|(w, _)| w.clone()).collect(), weak);
        }
        Tls::Ciphers => {
            first_tls.get_or_insert(s.at);
            let mut values = s.parts(&[':', ',', ';']);
            // Apache httpd names the protocol first.
            if s.args.len() > 1
                && s.key.to_ascii_lowercase().starts_with("ssl")
                && matches!(s.args[0].text.to_ascii_lowercase().as_str(), "ssl" | "tlsv1.3")
            {
                values.remove(0);
            }
            let list = cipher_list(values.iter().map(|(v, at)| (v.as_str(), *at)));
            let offered: Vec<_> = list.offered.iter().map(|(v, at)| (v.to_string(), *at)).collect();
            (d.detector, d.suites) = ("config.tls.ciphers", true);
            emit_list(out, &d, &offered, cipher_list_entry);
            if let Some(at) = list.no_level {
                let f =
                    Finding::new(AssetKind::Algorithm, Some(alg::unrecognised_name()), Usage::Unknown, loc(s.path, s.text, at), d.detector);
                out.push(Excerpts::new(&d).add(f, at).with_note(NO_LEVEL));
            }
        }
        Tls::Groups => {
            let value = s.args.iter().map(|a| a.text.as_str()).collect::<Vec<_>>().join(" ");
            let value = value.trim();
            if ["auto", "automatic", "+automatic"].iter().any(|w| value.eq_ignore_ascii_case(w)) {
                return;
            }
            first_tls.get_or_insert(s.at);
            *saw_groups = true;
            let list = alg::tls_group_list(value);
            // The list is read as a whole, so the lines are looked up.
            let mut places: HashMap<String, usize> = HashMap::new();
            for (part, at) in s.parts(&[':', ',', '/']) {
                places.entry(part.trim_start_matches(['*', '?', '-']).to_string()).or_insert(at);
                places.entry(part).or_insert(at);
            }
            // An entry that breaks the syntax is not read, and said so.
            let mut values: Vec<(String, usize)> = Vec::new();
            for name in list.names.into_iter().chain(list.not_read) {
                let at = places.get(&name).copied().unwrap_or(s.at);
                values.push((name, at));
            }
            (d.detector, d.key_exchange) = ("config.tls.groups", true);
            d.defaults = value.to_ascii_uppercase().contains("DEFAULT").then_some(BUILT_IN);
            emit_list(out, &d, &values, alg::identify_all);
        }
        Tls::Signatures => {
            first_tls.get_or_insert(s.at);
            let mut values = s.parts(&[':', ',']);
            for (v, _) in &mut values {
                *v = v.trim_start_matches('?').to_string();
            }
            d.detector = "config.tls.signatures";
            emit_list(out, &d, &values, alg::identify_all);
        }
        Tls::DhParameters => {
            first_tls.get_or_insert(s.at);
            d.detector = "config.tls.dhparam";
            // The group is in another file; that DHE is on is known here.
            let first = s.args.first().map_or(s.at, |a| a.at(0));
            let mut f = Vec::new();
            emit_list(&mut f, &d, &[("dhparam".to_string(), first)], |_| vec![alg::dh(None)]);
            out.extend(
                f.into_iter().map(|f| f.with_note("the group and its size are in the file that this names, which is not read here")),
            );
        }
        Tls::Digest => {
            let mut values = s.parts(&[',']);
            // `default` is the digest that goes with the key, or OpenSSL's.
            values.retain(|(v, _)| !v.eq_ignore_ascii_case("default"));
            if values.iter().any(|(v, _)| is_template(v)) {
                found.unread.push(s.at);
                return;
            }
            d.detector = "config.openssl.digest";
            let from = out.len();
            emit_list(out, &d, &values, alg::identify_all);
            // It is signed, so it has to resist collisions.
            for f in out[from..].iter_mut().filter(|f| f.usage == Usage::Integrity) {
                f.usage = Usage::Authentication;
            }
        }
        Tls::KeySize => {
            let value = s.args.iter().map(|a| a.text.as_str()).collect::<String>();
            d.detector = "config.openssl.keysize";
            match value.trim().parse::<u32>() {
                Ok(bits) if bits > 0 => emit_list(out, &d, &[(value.trim().to_string(), s.at)], |_| vec![alg::rsa(Some(bits))]),
                _ => found.unread.push(s.at),
            }
        }
        Tls::TunnelCiphers | Tls::TunnelMac => {
            let values: Vec<_> = s.parts(&[':']).into_iter().map(|(v, at)| (v.trim_start_matches('?').to_string(), at)).collect();
            if values.iter().any(|(v, _)| is_template(v)) {
                found.unread.push(s.at);
                return;
            }
            (d.protocol, d.detector) = ("openvpn", "config.openvpn");
            emit_list(out, &d, &values, |v| match kind {
                _ if v.eq_ignore_ascii_case("none") => vec![alg::no_encryption()],
                Tls::TunnelMac => alg::identify_all(&format!("hmac-{v}")),
                _ => alg::identify_all(v),
            });
        }
        Tls::Command => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegisq_core::QuantumStatus;

    fn protocols(f: &[Finding]) -> Vec<&ProtocolInfo> {
        f.iter()
            .filter_map(|f| match &f.asset {
                AssetKind::Protocol(p) => Some(p),
                _ => None,
            })
            .collect()
    }

    /// U6-F11: a name that merely contains a hybrid's name was that hybrid.
    /// U1b-8: `SSLOpenSSLConfCmd` was taken for random text and masked, so
    /// the finding had another name than before.
    #[test]
    fn no_directive_that_is_read_looks_like_a_secret() {
        let f = scan_tls("httpd.conf", "SSLOpenSSLConfCmd Curves X25519:secp256r1\n");
        assert!(!f.is_empty());
        for f in &f {
            assert!(!format!("{} {} {:?}", f.name(), f.evidence, f.asset).contains("REDACTED"), "{f:?}");
        }
        // C1b-9: the settings of the tables, alone and after a command.
        let modules = ["", "proxy_", "grpc_", "uwsgi_", "zone_sync_"];
        let nginx = modules.iter().flat_map(|m| NGINX.iter().map(move |(k, _)| format!("{m}{k}")));
        let settings = nginx.chain(APACHE.iter().chain(OPENSSL).map(|(k, _)| shown(k).to_string()));
        for name in settings {
            for name in std::iter::once(name.clone()).chain(OPENSSL.iter().map(|(command, _)| format!("{name} {command}"))) {
                assert_eq!(aegisq_core::untrusted::safe_name(&name), name);
            }
        }
        // Every word in quotes in the code above, the directives among them.
        let code = include_str!("protocols.rs").split("mod tests {").next().unwrap_or_default();
        let code = code.replace("'\"'", "");
        for word in code.split('"').skip(1).step_by(2).filter(|w| w.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')) {
            assert_eq!(aegisq_core::untrusted::safe_name(shown(word)), shown(word));
        }
    }

    #[test]
    fn a_look_alike_of_a_hybrid_kex_name_is_unknown() {
        let pq = |name: &str| ssh_name("KexAlgorithms")(name).iter().any(|a| a.status.is_pq_safe());
        for name in [
            "sntrup761x25519-sha512",
            "sntrup761x25519-sha512@openssh.com",
            "sntrup4591761x25519-sha512@tinyssh.org",
            "mlkem768x25519-sha256",
            "MLKEM768x25519-SHA256",
            "mlkem768nistp256-sha256",
            "mlkem1024nistp384-sha384",
        ] {
            assert!(pq(name), "{name}");
        }
        for name in
            ["notmlkem768x25519-sha256", "x-kyber-sidh-broken", "mlkem768x25519-sha256-broken", "no-mlkem768x25519-sha256@x.example"]
        {
            assert!(!pq(name), "{name}");
            assert!(!ssh_name("KexAlgorithms")(name).is_empty(), "{name} is still reported");
        }
    }

    #[test]
    fn dialects() {
        assert_eq!(dialect_for("sshd_config", None), Some(Dialect::Ssh));
        assert_eq!(dialect_for("nginx.conf", Some("conf")), Some(Dialect::Tls));
        assert_eq!(dialect_for("openssl.cnf", Some("cnf")), Some(Dialect::Tls));
        assert_eq!(dialect_for("main.rs", Some("rs")), None);
    }

    #[test]
    fn ssh_classical_only() {
        let f = scan_ssh(
            "sshd_config",
            "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha1\nCiphers aes256-gcm@openssh.com,3des-cbc\n",
        );
        let p = protocols(&f);
        assert_eq!(p.len(), 1);
        assert!(!p[0].pq_offered && p[0].classical_offered);
        assert!(f.iter().any(|f| f.algorithm.as_ref().map(|a| a.name == "3DES").unwrap_or(false)));
        assert!(f.iter().any(|f| f.algorithm.as_ref().map(|a| a.name == "SHA-1").unwrap_or(false)));
    }

    /// In a list of signature algorithms `ssh-rsa` is RSA with SHA-1, in a
    /// certificate's algorithm too; `rsa-sha2-*` is not (RFC 8332, C34).
    #[test]
    fn ssh_signature_lists_tell_sha_1_from_sha_2() {
        let rows: &[(&str, &[&str], &str)] = &[
            ("ssh-rsa", &["RSA", "SHA-1"], "ssh-rsa (SHA-1)"),
            ("+ssh-rsa", &["RSA", "SHA-1"], "ssh-rsa (SHA-1)"),
            ("^ssh-rsa-cert-v01@openssh.com", &["RSA", "SHA-1"], "ssh-rsa (SHA-1)"),
            ("rsa-sha2-256", &["RSA"], "rsa-sha2-256 (SHA-256)"),
            ("rsa-sha2-512-cert-v01@openssh.com", &["RSA"], "rsa-sha2-512 (SHA-512)"),
            ("rsa-sha2-512,ssh-rsa,rsa-sha2-256", &["RSA", "SHA-1"], "ssh-rsa (SHA-1), rsa-sha2-256 (SHA-256), rsa-sha2-512 (SHA-512)"),
            ("ssh-ed25519", &["Ed25519"], ""),
        ];
        for key in [
            "HostKeyAlgorithms",
            "PubkeyAcceptedKeyTypes",
            "PubkeyAcceptedAlgorithms",
            "CASignatureAlgorithms",
            "HostbasedAcceptedAlgorithms",
        ] {
            for (list, names, note) in rows {
                let f = scan_ssh("sshd_config", &format!("{key} {list}\n"));
                let found: Vec<&str> = f.iter().map(|f| f.algorithm.as_ref().unwrap().name.as_str()).collect();
                assert_eq!(&found, names, "{key} {list}");
                let notes: Vec<&String> = f.iter().flat_map(|f| &f.notes).collect();
                let expected = format!("RSA signatures listed: {note}");
                assert_eq!(notes, Vec::from_iter((!note.is_empty()).then_some(&expected)), "{key} {list}");
            }
        }
    }

    /// `-` before a list removes all of it from the defaults, not only its
    /// first name: OpenSSH's `ssh -G` shows the same.
    #[test]
    fn a_list_removed_from_the_ssh_defaults_is_not_offered() {
        for key in ["HostKeyAlgorithms", "CASignatureAlgorithms", "Ciphers", "MACs"] {
            let list = "-ssh-dss,ssh-rsa,aes128-cbc,hmac-sha1";
            assert!(scan_ssh("sshd_config", &format!("{key} {list}\n")).is_empty(), "{key}");
            assert!(!scan_ssh("sshd_config", &format!("{key} {}\n", &list[1..])).is_empty(), "{key}");
        }
    }

    #[test]
    fn ssh_hybrid_first_marks_fallbacks() {
        let f = scan_ssh("sshd_config", "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256\n");
        let p = protocols(&f);
        assert!(p[0].pq_offered && p[0].classical_offered);
        let x = f.iter().find(|f| f.algorithm.as_ref().map(|a| a.name == "X25519").unwrap_or(false)).unwrap();
        assert!(x.fallback);
    }

    #[test]
    fn nginx() {
        let conf = r#"
server {
    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
    ssl_ciphers 'ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA:HIGH:!aNULL';
    ssl_ecdh_curve X25519:prime256v1;
}
"#;
        let f = scan_tls("nginx.conf", conf);
        let p = protocols(&f);
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].weak_versions, ["TLSv1.0", "TLSv1.1"]);
        assert!(p[1].classical_offered && !p[1].pq_offered);
        assert!(f.iter().any(|f| f
            .algorithm
            .as_ref()
            .map(|a| a.status == QuantumStatus::ClassicallyBroken && a.name == "3DES")
            .unwrap_or(false)));
    }

    fn algorithms(f: &[Finding]) -> Vec<&str> {
        f.iter().filter_map(|f| f.algorithm.as_ref()).map(|a| a.name.as_str()).collect()
    }

    /// C1-F1: a suite without a key exchange in its name uses RSA.
    #[test]
    fn suites_with_rsa_key_exchange() {
        let f = scan_tls("nginx.conf", "ssl_ciphers AES256-GCM-SHA384:AES128-GCM-SHA256;\n");
        assert_eq!(algorithms(&f), ["RSA", "AES-256-GCM", "AES-128-GCM"]);
        let f = scan_tls("nginx.conf", "ssl_ciphers aes256-sha256; # AES256-SHA\n");
        assert_eq!(algorithms(&f), ["RSA", "AES-256"]);
        let f = scan_tls("nginx.conf", "ssl_ciphers TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;\n");
        assert_eq!(algorithms(&f), ["AES-256-GCM", "ChaCha20-Poly1305"]);
    }

    #[test]
    fn cipher_list_keywords() {
        let of = |list: &str| {
            let f = scan_tls("nginx.conf", &format!("ssl_ciphers {list};\n"));
            algorithms(&f).into_iter().map(String::from).collect::<Vec<_>>()
        };
        assert_eq!(of("EECDH+AESGCM:EDH+AES256"), ["ECDH", "FFDH"]);
        assert_eq!(of("kRSA:aNULL"), ["RSA", "FFDH", "ECDH"]);
        assert_eq!(of("RSA+3DES:eNULL"), ["RSA", "3DES", "NULL cipher"]);
        assert_eq!(of("ECDHE-RSA-AES256-GCM-SHA384:!aNULL:-RC4:@SECLEVEL=2"), ["ECDH", "RSA", "AES-256-GCM"]);
        // A keyword AegisQ does not expand is said to be unknown.
        let f = scan_tls("nginx.conf", "ssl_ciphers HIGH:!aNULL;\n");
        assert_eq!(algorithms(&f), ["Unrecognised algorithm name"]);
        assert!(f[0].notes[0].contains("`HIGH`"), "{:?}", f[0].notes);
    }

    /// C1-F2: the group lists of OpenSSL 3.5.
    #[test]
    fn openssl_group_list_syntax() {
        let offers = |groups: &str| {
            let f = scan_tls("openssl.cnf", &format!("Groups = {groups}\n"));
            let p = protocols(&f);
            (p[0].pq_offered, p[0].classical_offered, p[0].offered.join(" "))
        };
        assert_eq!(
            offers("DEFAULT:-X25519MLKEM768"),
            (false, true, "X25519 secp256r1 X448 secp384r1 secp521r1 ffdhe2048 ffdhe3072".to_string())
        );
        assert_eq!(offers("X25519MLKEM768 / X25519"), (true, true, "X25519MLKEM768 X25519".to_string()));
        assert_eq!(offers("?*X25519MLKEM768/*X25519"), (true, true, "X25519MLKEM768 X25519".to_string()));
        assert_eq!(offers("X25519MLKEM768"), (true, false, "X25519MLKEM768".to_string()));
        // The draft is not the registered hybrid.
        assert_eq!(offers("X25519Kyber768Draft00"), (false, true, "X25519Kyber768Draft00".to_string()));
        let f = scan_tls("openssl.cnf", "Groups = X25519MLKEM768:fooGroup:?DEFAULT\n");
        let unknown = f.iter().find(|f| f.algorithm.as_ref().is_some_and(|a| a.status == QuantumStatus::Unknown)).unwrap();
        assert!(unknown.notes[0].contains("`fooGroup`, `?DEFAULT`"), "{:?}", unknown.notes);
    }

    #[test]
    fn unread_ssh_names_are_reported() {
        let f = scan_ssh("sshd_config", "Ciphers aes256-ctr,none,foo-cipher\n");
        assert_eq!(algorithms(&f), ["AES-256-CTR", "NULL cipher", "Unrecognised algorithm name"]);
        let f = scan_ssh("sshd_config", "KexAlgorithms ^mlkem768x25519-sha256\n");
        assert_eq!(f.last().unwrap().notes, [PREPENDED]);
        let f = scan_ssh("sshd_config", "KexAlgorithms -diffie-hellman-group14-sha1\n");
        assert_eq!((f.len(), f[0].notes.as_slice()), (1, [REMOVED.to_string()].as_slice()));
    }

    /// U6-F5: a name that a server sends is not configuration syntax.
    #[test]
    fn names_from_a_peer_are_not_read_as_configuration() {
        let v = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        let f = scan_ssh_offer(
            "ssh://h",
            &[
                ("KexAlgorithms", v(&["-x", "diffie-hellman-group1-sha1", "^curve25519-sha256", "=ecdh-sha2-nistp256"])),
                ("Ciphers", v(&["-aes", "3des-cbc", "arcfour", "+blowfish-cbc", "-des-cbc"])),
                ("MACs", vec![]),
            ],
        );
        for want in ["FFDH-1024", "SHA-1", "X25519", "ECDH-P256", "3DES", "RC4", "Blowfish", "DES"] {
            assert!(algorithms(&f).contains(&want), "{want}: {:?}", algorithms(&f));
        }
        let p = protocols(&f);
        assert!(p[0].classical_offered && !p[0].pq_offered);
        assert_eq!(p[0].offered.len(), 4);
        assert!(f.iter().any(|f| f.notes.iter().any(|n| n.contains("`-x`"))));
    }

    #[test]
    fn openssl_cnf_hybrid() {
        let f = scan_tls("openssl.cnf", "[system_default_sect]\nMinProtocol = TLSv1.2\nGroups = X25519MLKEM768:X25519\n");
        let p = protocols(&f);
        assert_eq!(p.len(), 1);
        assert!(p[0].pq_offered && p[0].classical_offered);
    }

    #[test]
    fn apache_conf_command() {
        let f = scan_tls("ssl.conf", "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1\nSSLOpenSSLConfCmd Groups X25519MLKEM768\n");
        let p = protocols(&f);
        assert_eq!(p.len(), 1);
        assert!(p[0].pq_offered && !p[0].classical_offered);
    }

    #[test]
    fn groups_not_configured() {
        let f = scan_tls("site.conf", "ssl_protocols TLSv1.2 TLSv1.3;\n");
        let p = protocols(&f);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].directive, "groups (not configured)");
    }

    /// The name, the line and the use of each algorithm.
    fn rows(f: &[Finding]) -> Vec<(&str, usize, Usage)> {
        f.iter().filter_map(|f| Some((f.algorithm.as_ref()?.name.as_str(), f.location.line?, f.usage))).collect()
    }

    fn weak(text: &str) -> Vec<String> {
        protocols(&scan_tls("x.conf", text)).into_iter().flat_map(|p| p.weak_versions.clone()).collect()
    }

    /// C1b-1: the directives of a block on one line.
    #[test]
    fn nginx_blocks_on_one_line() {
        let f = scan_tls("nginx.conf", "server { listen 443 ssl; ssl_protocols SSLv3; ssl_ciphers RC4-SHA; }\n");
        assert_eq!(protocols(&f)[0].weak_versions, ["SSLv3"]);
        assert_eq!(algorithms(&f), ["RSA", "RC4", "HMAC-SHA-1"]);
        // The excerpt begins at the directive.
        assert!(f[1].evidence.starts_with("ssl_ciphers RC4-SHA"), "{}", f[1].evidence);
        for text in [
            "server{ssl_protocols SSLv3;}",
            "a b;ssl_protocols SSLv3;",
            "} ssl_protocols SSLv3;",
            "a 'x;}' \"#\"; ssl_protocols 'SSLv3';",
            "a \"it's\"; ssl_protocols SSLv3; b 'c';",
            "log_format m '$a \"$b\" ;'; ssl_protocols \"SSLv3\";",
            "# it's\nssl_protocols SSLv3; # '",
            // Not nginx's syntax, but the settings are there.
            "a 'open\nssl_protocols SSLv3;\nb 'c;",
            "ssl_protocols SSLv3\nserver_name a;",
        ] {
            assert_eq!(weak(text), ["SSLv3"], "{text}");
        }
        for text in ["a b; # ssl_protocols SSLv3;", "a 'b; ssl_protocols SSLv3;';", "a ssl_protocols SSLv3;", "a #ssl_protocols\n;"] {
            assert!(weak(text).is_empty(), "{text}");
        }
    }

    /// C1b-2: a value over several lines, and the line of each part.
    #[test]
    fn values_over_several_lines() {
        let rsa = Usage::KeyEstablishment;
        let f = scan_tls("nginx.conf", "ssl_ciphers 'ECDHE-ECDSA-AES256-GCM-SHA384:\n  RC4-SHA:\n  # no comment: DES-CBC3-MD5';\n");
        assert!(rows(&f).contains(&("RC4", 2, Usage::DataEncryption)), "{:?}", rows(&f));
        assert!(rows(&f).contains(&("RSA", 2, rsa)) && rows(&f).contains(&("3DES", 3, Usage::DataEncryption)), "{:?}", rows(&f));
        assert_eq!(f.iter().find(|f| f.location.line == Some(2)).unwrap().evidence, "RC4-SHA:");
        let f = scan_tls("nginx.conf", "ssl_protocols TLSv1.2 # new\n  SSLv3\n  ;\nssl_ecdh_curve\n X25519\n;\n");
        assert_eq!(protocols(&f)[0].weak_versions, ["SSLv3"]);
        assert_eq!((rows(&f), f.last().unwrap().location.line), (vec![("X25519", 5, rsa)], Some(4)));

        let apache =
            "SSLCipherSuite ECDHE-ECDSA-AES256-GCM-SHA384:\\\r\n  RC4-SHA:\\\r\nDES-CBC3-SHA\r\nSSLProtocol \\\r\n  -all +TLSv1.1\r\n";
        let f = scan_tls("ssl.conf", apache);
        assert!(rows(&f).contains(&("RC4", 2, Usage::DataEncryption)) && rows(&f).contains(&("3DES", 3, Usage::DataEncryption)));
        let versions = f.iter().find(|f| matches!(&f.asset, AssetKind::Protocol(p) if !p.weak_versions.is_empty())).unwrap();
        assert_eq!(versions.location.line, Some(4));

        let f = scan_tls("openssl.cnf", "CipherString = ECDHE+AESGCM:\\\nRC4-SHA # RC2-CBC-MD5\nMinProtocol = TLSv1.2\n");
        assert_eq!(rows(&f), [("ECDH", 1, rsa), ("RSA", 2, rsa), ("RC4", 2, Usage::DataEncryption), ("HMAC-SHA-1", 2, Usage::Integrity)]);
    }

    /// C1b-3: the directory says what the files in it are.
    #[test]
    fn the_directory_chooses_the_dialect() {
        let of = |path: &str| {
            let name = path.rsplit(['/', '!']).next().unwrap();
            dialect_for_path(path, name.rsplit_once('.').map(|(_, e)| e))
        };
        for path in [
            "etc/ssh/sshd_config.d/50-legacy.conf",
            "sshd_config.d/legacy",
            "etc/ssh/ssh_config.d/a/b.conf",
            "etc.tar!etc/ssh/sshd_config.d/x.conf",
            "etc\\ssh\\SSHD_CONFIG.D\\x.conf",
            "home/a/.ssh/config",
            "crypto-policies/back-ends/opensshserver.config",
            "etc/ssh/sshd_config",
        ] {
            assert_eq!(of(path), Some(Dialect::Ssh), "{path}");
        }
        for path in ["etc/nginx/sites-enabled/shop", "conf.d/ssl.conf", "crypto-policies/back-ends/openssl.config"] {
            assert_eq!(of(path), Some(Dialect::Tls), "{path}");
        }
        for path in ["a/config", ".ssh/known_hosts", "sites-enabled/a/readme.md", "web.config"] {
            assert_eq!(of(path), None, "{path}");
        }
        // An `Include` can name any file: the settings tell.
        let text = "KexAlgorithms diffie-hellman-group1-sha1\nCiphers 3des-cbc\nMACs hmac-md5\n";
        let scan = read(Dialect::Tls, "legacy.conf", text);
        assert_eq!(algorithms(&scan.findings), ["FFDH-1024", "SHA-1", "3DES", "HMAC-MD5"]);
        assert_eq!((scan.kinds, scan.unread), (vec!["config.ssh", "config.tls"], None));
        assert_eq!(algorithms(&read(Dialect::Tls, "legacy.conf", "Ciphers 3des-cbc\n").findings), ["3DES"]);
        assert_eq!(read(Dialect::Tls, "stunnel.conf", "ciphers = RC4-SHA\n").kinds, ["config.tls"]);
        let scan = read(Dialect::Ssh, "nginx-ssh.conf", "ssl_protocols SSLv3;\n");
        assert_eq!(protocols(&scan.findings)[0].weak_versions, ["SSLv3"]);
    }

    /// C1b-4: RSA that encrypts the key is not RSA that signs.
    #[test]
    fn rsa_key_transport_is_key_establishment() {
        let uses = |list: &str| -> Vec<Usage> {
            let f = scan_tls("nginx.conf", &format!("ssl_ciphers {list};\n"));
            rows(&f).into_iter().filter(|(n, ..)| *n == "RSA").map(|(.., u)| u).collect()
        };
        let (key, signs) = (Usage::KeyEstablishment, Usage::Authentication);
        assert_eq!(uses("AES256-GCM-SHA384:AES128-GCM-SHA256"), [key]);
        assert_eq!(uses("TLS_RSA_WITH_AES_128_CBC_SHA"), [key]);
        assert_eq!(uses("SSL_RSA_WITH_RC4_128_SHA"), [key]);
        assert_eq!(uses("RSA-PSK-AES256-GCM-SHA384"), [key]);
        assert_eq!(uses("kRSA"), [key]);
        assert_eq!(uses("ECDHE-RSA-AES256-GCM-SHA384:DHE-RSA-AES256-SHA"), [signs]);
        assert_eq!(uses("ECDHE-RSA-AES256-GCM-SHA384:AES256-SHA"), [signs, key]);
        // RFC 4432: the SSH exchanges that encrypt with RSA.
        let f = scan_ssh("sshd_config", "KexAlgorithms mlkem768x25519-sha256,rsa2048-sha256\n");
        assert_eq!(rows(&f)[1], ("RSA-2048", 1, key));
        assert!(protocols(&f)[0].classical_offered);
        assert_eq!(rows(&scan_ssh("sshd_config", "HostKeyAlgorithms rsa-sha2-256\n")), [("RSA", 1, signs)]);
    }

    /// C1b-9: `all`, and the settings that were ignored.
    #[test]
    fn apache_all_is_every_version() {
        assert_eq!(weak("SSLProtocol all -SSLv3\n"), ["TLSv1.0", "TLSv1.1"]);
        assert_eq!(weak("SSLProtocol all\n"), ["SSLv3", "TLSv1.0", "TLSv1.1"]);
        assert_eq!(weak("SSLProtocol +all -SSLv3 -TLSv1\n"), ["TLSv1.1"]);
        assert_eq!(weak("SSLProtocol -all +TLSv1.2\n"), [""; 0]);
        assert_eq!(weak("SSLProtocol -TLSv1 +TLSv1\n"), ["TLSv1.0"]);
        assert_eq!(weak("Protocol = ALL,-SSLv3,-TLSv1\n"), ["TLSv1.1"]);
    }

    #[test]
    fn settings_that_were_ignored_are_read() {
        for (text, want) in [
            ("SSLProxyProtocol TLSv1.1\n", "TLSv1.1"),
            ("ssl_conf_command MinProtocol TLSv1;\n", "TLSv1.0"),
            ("SSLOpenSSLConfCmd MinProtocol TLSv1\n", "TLSv1.0"),
            ("SSLOpenSSLConfCmd Protocol \"ALL,-SSLv3,-TLSv1\"\n", "TLSv1.1"),
            ("grpc_ssl_protocols TLSv1;\n", "TLSv1.0"),
            ("uwsgi_ssl_protocols TLSv1;\n", "TLSv1.0"),
            ("system_default.MinProtocol = TLSv1\n", "TLSv1.0"),
            ("MaxProtocol = TLSv1.1\n", "TLSv1.1"),
            ("MinProtocol = None\n", "SSLv3"),
            ("MinProtocol = DTLSv1\n", "DTLSv1.0"),
        ] {
            assert_eq!(weak(text), [want], "{text}");
        }
        for (text, want) in [
            ("grpc_ssl_ciphers RC4-SHA;\n", "RC4"),
            ("SSLProxyCipherSuite RC4-SHA\n", "RC4"),
            ("SSLCipherSuite SSL RC4-SHA\n", "RC4"),
            ("proxy_ssl_conf_command CipherString RC4-SHA;\n", "RC4"),
            ("ssl_ciphers = 'RC4-SHA' # PostgreSQL\n", "RC4"),
            ("ciphers = RC4-SHA\n", "RC4"),
            ("SSLOpenSSLConfCmd ECDHParameters secp384r1\n", "ECDH-P384"),
            ("SSLOpenSSLConfCmd SignatureAlgorithms RSA+SHA1\n", "SHA-1"),
            ("SignatureAlgorithms = RSA+SHA256:DSA+SHA256\n", "DSA"),
            ("ssl_dhparam /etc/nginx/dh.pem;\n", "FFDH"),
        ] {
            assert!(algorithms(&scan_tls("x.conf", text)).contains(&want), "{text}: {:?}", algorithms(&scan_tls("x.conf", text)));
        }
        for (text, want) in [
            ("HostbasedAcceptedKeyTypes ssh-dss\n", "DSA"),
            ("GSSAPIKexAlgorithms gss-group1-sha1-\n", "FFDH-1024"),
            ("Cipher 3des\n", "3DES"),
            ("RequiredRSASize 1024\n", "RSA-1024"),
            ("Ciphers=\"3des-cbc\" # comment\n", "3DES"),
        ] {
            assert!(algorithms(&scan_ssh("ssh_config", text)).contains(&want), "{text}");
        }
        assert_eq!(protocols(&scan_ssh("ssh_config", "Protocol 2,1\n"))[0].weak_versions, ["SSHv1"]);
        assert!(scan_ssh("ssh_config", "Protocol 2\nRequiredRSASize 3072\nIdentityFile a\n").is_empty());
    }

    #[test]
    fn settings_that_are_not_read_are_counted() {
        for text in [
            "x\nssl_new_protocols TLSv1;\n",
            "x\nssl_conf_command NewThing a;\n",
            "x\nSSLOpenSSLConfCmd NewThing a\n",
            "x\nSSLPolicy modern\n",
            "x\nssl_protocols {{ versions }};\n",
            "x\nssl_protocols $versions;\n",
            "x\nMinProtocol = $ENV::VERSION\n",
            "x\nssl-default-bind-ciphers RC4-SHA\n",
            "x\n bind :443 ssl crt a ciphers RC4-SHA\n",
            "x\nssl.cipher-list = \"RC4-SHA\"\n",
            "x\nssl_min_protocol = TLSv1\n",
            "x\nserver { ssl_new_protocols TLSv1; }\n",
        ] {
            assert_eq!(read(Dialect::Tls, "x.conf", text).unread, Some((1, 2)), "{text}");
        }
        for text in ["NewKexAlgorithms a\n", "GSSAPIKeyExchange yes\n", "FooCiphers b\n"] {
            assert_eq!(read(Dialect::Ssh, "sshd_config", text).unread, Some((1, 1)), "{text}");
        }
        for text in [
            "ssl_certificate a.pem;\nssl_prefer_server_ciphers on;\nssl_session_cache shared:SSL:1m;\nssl_conf_command Options KTLS;\n",
            "SSLHonorCipherOrder on\nSSLCertificateFile a\nSSLOptions +StdEnvVars\nSSLEngine on\n",
            "bind :443 ssl crt a\nbind :80\nprotocol = tcp\n",
            "proxy_set_header X-SSL-Protocol $ssl_protocol;\nmap $ssl_protocol $x { TLSv1 1; }\n",
            "ssl_ciphers 'ECDHE-RSA-AES256-GCM-SHA384\n TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256';\n",
            "Port 22\nGSSAPIKeyExchange no\nHostKey a\nMatch all\n",
        ] {
            for dialect in [Dialect::Tls, Dialect::Ssh] {
                assert_eq!(read(dialect, "x.conf", text).unread, None, "{text}");
            }
        }
    }

    /// A hybrid beside a name that is not known is no hybrid-only list.
    #[test]
    fn an_unknown_key_exchange_is_counted_as_classical() {
        let f = scan_ssh("sshd_config", "KexAlgorithms mlkem768x25519-sha256,foo-kex\n");
        let p = f.last().unwrap();
        assert!(protocols(&f)[0].classical_offered && p.notes == [ASSUMED], "{:?}", p.notes);
        let f = scan_ssh("sshd_config", "KexAlgorithms mlkem768x25519-sha256\n");
        assert!(!protocols(&f)[0].classical_offered);
    }

    /// V4-1: values on another line than their directive.
    #[test]
    fn a_long_continuation_line_is_masked_once() {
        let names = |n: usize, part: &str| (0..n).map(|i| format!("{part}{}:", 512 + i)).collect::<String>();
        // 7,500 names took 7 seconds: a fixed time, but far from both.
        for (before, part, after) in [
            ("ssl_ciphers 'a\n", "RSA-", "';\n"),
            ("SSLCipherSuite a\\\n", "RSA-", "\n"),
            ("CipherString = a\\\n", "RSA-", "\n"),
            ("ssl_ecdh_curve 'a\n", "rsa", "';\n"),
            ("ssl_ciphers 'a\n b\n", "x:RSA-", "\nc';\n"),
            ("Groups = a\\\n b\\\n", "rsa", "\n"),
            ("default_md = a\\\n", "sha256,rsa", "\n"),
        ] {
            let start = std::time::Instant::now();
            let found = read(Dialect::Tls, "x.conf", &format!("{before}{}{after}", names(7_500, part))).findings;
            assert!(found.len() > 7_000 || part.contains("sha"), "{before}: {}", found.len());
            assert!(start.elapsed().as_secs() < 3, "{before}: {:?}", start.elapsed());
        }
        // The excerpt is the line of the value.
        let f = scan_tls("nginx.conf", "ssl_ciphers 'AES128-SHA\n  RC4-MD5';\n");
        let rc4 = f.iter().find(|f| f.name() == "RC4").unwrap();
        assert_eq!((rc4.location.line, rc4.evidence.as_str()), (Some(2), "RC4-MD5';"));
    }

    /// V4-3: a quote in Lua is no quote of nginx.
    #[test]
    fn a_lua_block_hides_nothing() {
        let server = "server { listen 443 ssl; ssl_protocols SSLv3; ssl_ciphers RC4-SHA; }";
        for block in [
            "ngx.say('key \"' .. k)",
            "-- don't\n",
            "local t = { a = { \"}\" }, b = '}' }",
            "--[[ ' } ]] x()",
            "s = [==[ \" ]] } ]==]",
            "s = 'a\\'}\"'",
            "",
        ] {
            for name in ["content_by_lua_block", "set_by_lua_block $x", "Access_By_Lua_Block"] {
                let text = format!("location / {{ {name} {{ {block} }} }}\n{server}\n# \"later\"\nx \"y\";\n");
                let read = read(Dialect::Tls, "nginx.conf", &text);
                let found = algorithms(&read.findings);
                assert!(found.contains(&"RC4") && !weak(&text).is_empty() && read.unread.is_none(), "{text}: {found:?}");
            }
        }
        // Without its end it is read as before.
        assert!(weak(&format!("a_by_lua_block {{ '\n{}\n", server.replace("; ", ";\n"))).contains(&"SSLv3".to_string()));
        // Another stray quote: what it hides is counted.
        for text in [format!("x \"a;\n{server}\ny \"b;\n"), format!("x \"a; {server} y \"b;\n")] {
            assert!(read(Dialect::Tls, "nginx.conf", &text).unread.is_some(), "{text}");
        }
        for text in ["log_format a '$ssl_ciphers $ssl_protocols ;\n$ssl_protocol';\n", "add_header a \"ssl_ciphers\";\n"] {
            assert!(read(Dialect::Tls, "nginx.conf", text).unread.is_none(), "{text}");
        }
    }

    /// V4-4: settings beside those of TLS.
    #[test]
    fn settings_of_openssl_commands_and_tunnels_are_read() {
        let of = |file: &str, text: &str| {
            let read = read(dialect_for_path(file, file.rsplit_once('.').map(|(_, e)| e)).unwrap(), file, text);
            let mut names: Vec<String> = read.findings.iter().map(|f| format!("{} {}", f.location.line.unwrap(), f.name())).collect();
            names.sort();
            (names, read.unread)
        };
        let some = |names: &[&str]| (names.iter().map(|n| n.to_string()).collect::<Vec<_>>(), None);
        assert_eq!(of("openssl.cnf", "[req]\ndefault_bits = 1024 # small\ndefault_md = md5\n"), some(&["2 RSA-1024", "3 MD5"]));
        assert_eq!(of("openssl.cnf", "[tsa]\nsigner_digest = sha1\ndigests = md5, sha256\n"), some(&["2 SHA-1", "3 MD5", "3 SHA-256"]));
        assert_eq!(of("openssl.cnf", "default_md = default\n"), some(&[]));
        assert_eq!(of("openssl.cnf", "default_md = $ENV::MD\n"), (vec![], Some((1, 1))));
        assert_eq!(of("openssl.cnf", "\ndefault_bits = $ENV::BITS\n"), (vec![], Some((1, 2))));
        for file in ["server.conf", "client.ovpn"] {
            assert_eq!(of(file, "dev tun\ncipher BF-CBC\nauth MD5\n"), some(&["2 Blowfish", "3 HMAC-MD5"]), "{file}");
        }
        let ciphers = "data-ciphers AES-256-GCM:?DES-CBC # old\ncipher none\nauth SHA256 ; x\n";
        assert_eq!(of("server.conf", ciphers), some(&["1 AES-256-GCM", "1 DES", "2 NULL cipher", "3 HMAC-SHA-256"]));
        for text in ["conn a\n  ike=3des-md5-modp768!\n", "x\n esp = aes128-sha1\n", "x\nproposals = 3des-md5-modp768\n"] {
            assert_eq!(of("ipsec.conf", text), (vec![], Some((1, 2))), "{text}");
        }
        // U2A-4: `swanctl.conf` can be written on one line.
        for text in [
            "\nconnections { a { proposals = 3des-md5-modp768 } }\n",
            "\nconnections{a{version=1;esp_proposals=des-md5}}\n",
            "\n  children { b { ah_proposals = md5 } }\n",
        ] {
            assert_eq!(of("swanctl.conf", text), (vec![], Some((1, 2))), "{text}");
        }
        for text in ["# a { proposals = 3des }\n", "a { proposals = }\n", "location / { esp = /boot/efi; }\n"] {
            assert_eq!(of("swanctl.conf", text), some(&[]), "{text}");
        }
        for text in ["auth required pam_unix.so\nauth basic\ncipher\n", "esp = /boot/efi\nike=\n", "authby=secret\n"] {
            assert_eq!(of("x.conf", text), some(&[]), "{text}");
        }
        // It is signed: SHA-1 fails where collisions count.
        assert_eq!(scan_tls("openssl.cnf", "default_md = sha1\n")[0].usage, Usage::Authentication);
    }

    /// V4-7: what `!` and `-` take out, and the level.
    #[test]
    fn suites_that_are_taken_out_are_not_offered() {
        let of = |list: &str| {
            let f = scan_tls("nginx.conf", &format!("ssl_ciphers {list};\n"));
            algorithms(&f).into_iter().map(String::from).collect::<Vec<_>>()
        };
        for list in [
            "HIGH:RC4-SHA:!RC4",
            "HIGH:!RC4:RC4-SHA",
            "RC4:-RC4",
            "RC4-MD5:!MD5",
            "kRSA+RC4:!RC4",
            "ADH-RC4-MD5:!aNULL",
            "RC4-SHA:!RC4-SHA",
            "EXP-RC4-MD5:!EXPORT",
        ] {
            assert!(!of(list).contains(&"RC4".to_string()), "{list}: {:?}", of(list));
        }
        for list in ["-RC4:RC4-SHA", "RC4-SHA:!RC2", "RC4-SHA:!kRSA+RC4", "RC4-SHA:!rc4", "+RC4", "RC4-SHA:!HIGH", "RC4-SHA:-RC4:RC4-SHA"] {
            assert!(of(list).contains(&"RC4".to_string()), "{list}: {:?}", of(list));
        }
        assert!(!of("DES-CBC3-SHA:!3DES").contains(&"3DES".to_string()));
        assert!(of("DES-CBC3-SHA:!DES").contains(&"3DES".to_string()));
        for list in ["DEFAULT:@SECLEVEL=0", "DEFAULT@SECLEVEL=0", "@SECLEVEL=0:HIGH"] {
            let f = scan_tls("nginx.conf", &format!("ssl_ciphers {list};\n"));
            assert!(f.iter().any(|f| f.notes.iter().any(|n| n == NO_LEVEL)), "{list}");
        }
        for list in ["DEFAULT:@SECLEVEL=2", "HIGH:@STRENGTH"] {
            let f = scan_tls("nginx.conf", &format!("ssl_ciphers {list};\n"));
            assert!(!f.iter().any(|f| f.notes.iter().any(|n| n == NO_LEVEL)), "{list}");
        }
    }

    #[test]
    fn long_files_are_read_in_linear_time() {
        let start = std::time::Instant::now();
        let n = 2_000_000;
        for part in [
            "ssl_ciphers RC4-SHA;\n",
            "ssl_ciphers ",
            "'",
            "\"'",
            "' \"\n",
            "\\",
            "\\\n",
            "\"\nssl_protocols a",
            "a{",
            "$",
            "${",
            "#",
            "=",
            "SSLCipherSuite a\\\n",
            "SSLProtocol all -all ",
            "groups=\\\n",
            "groups=a:b\n",
            ":X25519",
            "\n",
            "é'",
            "ssl_x_ciphers\n",
            "Ciphers a\n",
            "a_by_lua_block { [[",
            "a_by_lua_block { \"",
            "a_by_lua_block{}",
            "--[=[",
            "ssl_ciphers a!b:-RC4:!c:",
            "'ssl_protocols ;'",
        ] {
            for prefix in ["", "ssl_ciphers ", "ssl_ecdh_curve ", "SSLCipherSuite ", "Groups = ", "KexAlgorithms ", "ssl_conf_command "] {
                let text = format!("{prefix}{}", part.repeat(n / 60 / part.len()));
                read(Dialect::Tls, "x.conf", &text);
            }
        }
        for part in ["ssl_ciphers RC4-SHA;\n", "' \"\n", "\"\nssl_protocols a", "SSLCipherSuite a\\\n", "groups=\\\n"] {
            read(Dialect::Tls, "x.conf", &part.repeat(n / 4 / part.len()));
        }
        // All on one line: the excerpts, which are slow, are limited.
        read(Dialect::Tls, "x.conf", &"ssl_ciphers RC4-SHA;".repeat(10_000));
        let rsa: String = (512..10_000).map(|bits| format!("rsa{bits},")).collect();
        scan_ssh("sshd_config", &format!("HostKeyAlgorithms {rsa}\n"));
        assert!(start.elapsed().as_secs() < 30, "{:?}", start.elapsed());
    }

    /// V1-7: a comment on the line was read as a part of the list, and the
    /// note on the unknown names repeated a password in it.
    #[test]
    fn a_password_after_a_list_is_in_no_field() {
        for tail in [
            "; password lm43sunflower1",
            "; password sunflower",
            "; password=sunflower",
            "# api_token lm43sunflower1",
            "; password: lm43sunflower1",
        ] {
            for (name, line) in
                [("stunnel.conf", "ciphers = RC4-MD5"), ("nginx.conf", "ssl_ciphers RC4-MD5"), ("sshd_config", "Ciphers 3des-cbc")]
            {
                let mut stats = crate::ScanStats::default();
                let text = format!("{line} {tail}\n");
                let found = crate::scan_bytes(name, text.as_bytes(), time::OffsetDateTime::UNIX_EPOCH, &mut stats);
                assert!(!found.is_empty(), "{name}: {text}");
                for f in &found {
                    let notes = f.notes.join("\n");
                    assert!(!notes.contains("sunflower"), "{name}: {text}: {notes}");
                    let shown = serde_json::to_string(f).unwrap();
                    assert!(!shown.contains("lm43sunflower1"), "{name}: {text}: {shown}");
                }
            }
        }
    }
}
