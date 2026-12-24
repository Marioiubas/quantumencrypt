//! Protocol configuration: OpenSSH, nginx, Apache httpd and OpenSSL config.
//!
//! The most important question for harvest-now-decrypt-later is "which key
//! exchanges does this endpoint offer?", so each key-exchange directive
//! becomes a protocol finding that records whether a post-quantum hybrid is
//! offered and whether a classical fallback remains.

use aegisq_core::algorithm::{self as alg, Algorithm, Primitive};
use aegisq_core::finding::redact;
use aegisq_core::{AssetKind, Confidence, Finding, Location, ProtocolInfo, Usage};

/// Which configuration dialect a file is, judged by its name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dialect {
    Ssh,
    /// nginx, Apache httpd and OpenSSL `openssl.cnf`-style TLS settings.
    Tls,
}

pub fn dialect_for(file_name: &str, ext: Option<&str>) -> Option<Dialect> {
    let n = file_name.to_ascii_lowercase();
    if n.starts_with("sshd_config") || n.starts_with("ssh_config") || (n.ends_with(".conf") && n.contains("ssh")) {
        return Some(Dialect::Ssh);
    }
    match ext.map(str::to_ascii_lowercase).as_deref() {
        Some("conf") | Some("cnf") | Some("cfg") | Some("vhost") | Some("include") => Some(Dialect::Tls),
        None if n == "default" || n.contains("nginx") || n.contains("httpd") || n.contains("apache") => Some(Dialect::Tls),
        _ => None,
    }
}

fn usage_for(a: &Algorithm) -> Usage {
    match a.primitive {
        Primitive::KeyAgree | Primitive::Kem => Usage::KeyEstablishment,
        Primitive::Signature | Primitive::Pke => Usage::Authentication,
        Primitive::Hash | Primitive::Mac | Primitive::Xof => Usage::Integrity,
        _ => Usage::DataEncryption,
    }
}

fn loc(path: &str, line: usize) -> Location {
    Location { path: path.to_string(), line: Some(line) }
}

/// Where a configuration list came from.
struct Directive<'a> {
    path: &'a str,
    line_no: usize,
    raw_line: &'a str,
    protocol: &'a str,
    name: &'a str,
    /// The list negotiates key exchange (groups / KexAlgorithms).
    key_exchange: bool,
    detector: &'a str,
    /// How the list relates to defaults that are not in the file.
    defaults: Option<&'static str>,
}

const APPENDED: &str = "list is appended to the implementation defaults, which are not visible here";
const PREPENDED: &str = "list is put before the implementation defaults, which are not visible here";
const BUILT_IN: &str = "DEFAULT is read as the built-in list of OpenSSL 3.5; other versions have another list or do not know the word";
const REMOVED: &str = "list is removed from the implementation defaults, which are not visible here";

/// The names for a note, without what could be a secret, and only a few.
fn quoted(names: &[&str]) -> String {
    let mut s = names.iter().take(5).map(|n| format!("`{}`", redact(n))).collect::<Vec<_>>().join(", ");
    if names.len() > 5 {
        s.push_str(&format!(" and {} more", names.len() - 5));
    }
    s
}

/// Emit one algorithm finding per value that `read` identifies, one of status
/// `unknown` for those it does not, and a protocol finding for key-exchange
/// directives.
fn emit_list(out: &mut Vec<Finding>, d: &Directive, values: &[String], read: impl Fn(&str) -> Vec<Algorithm>) {
    let Directive { path, line_no, raw_line, protocol, name: directive, key_exchange, detector, defaults } = *d;
    // These lists name signature algorithms, not key types: `ssh-rsa` is RSA
    // with SHA-1 (RFC 8332), which it is not as the type of a key.
    let signature =
        ["HostKeyAlgorithms", "PubkeyAcceptedAlgorithms", "CASignatureAlgorithms", "HostbasedAcceptedAlgorithms"].contains(&directive);
    let rsa_signatures = || {
        let offered = |name: &str| values.iter().any(|v| v.split("-cert-").next() == Some(name));
        let names = [("ssh-rsa", "SHA-1"), ("rsa-sha2-256", "SHA-256"), ("rsa-sha2-512", "SHA-512")];
        names.iter().filter(|(name, _)| offered(name)).map(|(name, hash)| format!("{name} ({hash})")).collect::<Vec<_>>().join(", ")
    };
    let mut seen_pq = false;
    let mut pq_offered = false;
    let mut classical_offered = false;
    let mut seen = std::collections::HashSet::new();
    let mut unread = Vec::new();
    for v in values {
        let found = read(v);
        if found.is_empty() {
            unread.push(v.as_str());
        }
        for a in found {
            let safe = a.status.is_pq_safe();
            if key_exchange && (a.primitive == Primitive::KeyAgree || a.primitive == Primitive::Kem) {
                pq_offered |= safe;
                // Today's peers do not know a draft hybrid and use its
                // classical fallback.
                classical_offered |= a.is_shor_breakable() || a.family == alg::Family::HybridKem && !safe;
            }
            let fallback = seen_pq && !safe;
            seen_pq |= safe && key_exchange;
            if !seen.insert(a.name.clone()) {
                continue;
            }
            let usage = usage_for(&a);
            let mut f = Finding::new(AssetKind::Algorithm, Some(a), usage, loc(path, line_no), detector).with_evidence(raw_line);
            f.fallback = fallback;
            if signature && f.algorithm.as_ref().is_some_and(|a| a.family == alg::Family::Rsa) {
                let names = rsa_signatures();
                if !names.is_empty() {
                    f = f.with_note(format!("RSA signatures listed: {names}"));
                }
            }
            out.push(f);
        }
    }
    if !unread.is_empty() {
        out.push(
            Finding::new(AssetKind::Algorithm, Some(alg::unrecognised_name()), Usage::Unknown, loc(path, line_no), detector)
                .with_evidence(raw_line)
                .with_note(format!("not classified, so what they offer is unknown: {}", quoted(&unread))),
        );
    }
    if key_exchange {
        let mut f = Finding::new(
            AssetKind::Protocol(ProtocolInfo {
                protocol: protocol.into(),
                directive: directive.into(),
                offered: values
                    .iter()
                    .enumerate()
                    .map(|(i, v)| if i == 0 && defaults == Some(APPENDED) { format!("+{v}") } else { v.clone() })
                    .collect(),
                pq_offered,
                classical_offered,
                weak_versions: vec![],
            }),
            None,
            Usage::KeyEstablishment,
            loc(path, line_no),
            detector,
        )
        .with_evidence(raw_line);
        if let Some(note) = defaults {
            f = f.with_note(note);
        }
        out.push(f);
    }
}

/// Parse an OpenSSH `sshd_config` / `ssh_config`.
pub fn scan_ssh(path: &str, text: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, |c: char| c.is_whitespace() || c == '=');
        let key = parts.next().unwrap_or("").to_ascii_lowercase();
        let value = parts.next().unwrap_or("").trim().trim_start_matches('=').trim();
        let (directive, kex) = match key.as_str() {
            "kexalgorithms" => ("KexAlgorithms", true),
            "hostkeyalgorithms" => ("HostKeyAlgorithms", false),
            "pubkeyacceptedalgorithms" | "pubkeyacceptedkeytypes" => ("PubkeyAcceptedAlgorithms", false),
            "casignaturealgorithms" => ("CASignatureAlgorithms", false),
            "hostbasedacceptedalgorithms" => ("HostbasedAcceptedAlgorithms", false),
            "ciphers" => ("Ciphers", false),
            "macs" => ("MACs", false),
            _ => continue,
        };
        // The first character says what the list does to the defaults
        // (sshd_config(5)); a `-` removes every name in it, so none of them
        // is offered here.
        let value = value.trim_matches('"');
        let (list, defaults) = match value.as_bytes().first() {
            Some(b'-') => ("", Some(REMOVED)),
            Some(b'+') => (&value[1..], Some(APPENDED)),
            Some(b'^') => (&value[1..], Some(PREPENDED)),
            _ => (value, None),
        };
        let values: Vec<String> = list.split(',').map(str::trim).filter(|v| !v.is_empty()).map(String::from).collect();
        let d = Directive {
            path,
            line_no: i + 1,
            raw_line: raw,
            protocol: "ssh",
            name: directive,
            key_exchange: kex,
            detector: "config.ssh",
            defaults,
        };
        emit_list(&mut out, &d, &values, ssh_name(directive));
    }
    out
}

/// How a name in the list `directive` of SSH reads.
fn ssh_name(directive: &str) -> impl Fn(&str) -> Vec<Algorithm> + '_ {
    move |name| match name {
        "none" if directive == "Ciphers" => vec![alg::no_encryption()],
        _ => {
            let found = alg::identify_all(name);
            if found.iter().any(|a| a.status.is_pq_safe()) && directive == "KexAlgorithms" && !is_pq_kex_name(name) {
                return vec![alg::unrecognised_name()];
            }
            found
        }
    }
}

/// The words that the names of post-quantum key exchange methods of SSH are
/// made of (IANA SSH parameters, OpenSSH, tinyssh, and the drafts that AWS
/// and Open Quantum Safe shipped), longest first where one starts another.
const PQ_KEX_WORDS: &str = "mceliece curve25519 frodokem nistp256 nistp384 nistp521 classic x25519 hybrid sntrup ntruprime \
     shake mlkem kyber frodo x448 ecdh bike ntru hrss hqc hps sha aes kem ml l r d x";

/// Whether a method with a post-quantum algorithm in its name is one, as far
/// as its name can say: it holds nothing but the known words and numbers.
/// `notmlkem768x25519-sha256` names no known method, so it proves nothing
/// about the server (U6-F11).
fn is_pq_kex_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    // `@openssh.com`: who defined the name.
    let mut rest = name.split('@').next().unwrap_or("");
    while !rest.is_empty() {
        let number = rest.trim_start_matches(|c: char| c.is_ascii_digit() || matches!(c, '-' | '_'));
        rest = if number.len() < rest.len() {
            number
        } else {
            match PQ_KEX_WORDS.split(' ').find_map(|w| rest.strip_prefix(w)) {
                Some(r) => r,
                None => return false,
            }
        };
    }
    true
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
        let d = Directive {
            path,
            line_no: i + 1,
            raw_line: &format!("{directive} {}", names.join(",")),
            protocol: "ssh",
            name: directive,
            key_exchange: *directive == "KexAlgorithms",
            detector: "config.ssh",
            defaults: None,
        };
        // The sign in front of a name is no part of any algorithm's name.
        let read = ssh_name(directive);
        emit_list(&mut out, &d, names, |name| read(name.trim_start_matches(['-', '+', '^', '='])));
    }
    out
}

const WEAK_TLS: &[(&str, &str)] =
    &[("sslv2", "SSLv2"), ("sslv3", "SSLv3"), ("tlsv1", "TLSv1.0"), ("tlsv1.0", "TLSv1.0"), ("tlsv1.1", "TLSv1.1")];

fn weak_versions(tokens: &[&str]) -> Vec<String> {
    let mut v = Vec::new();
    for t in tokens {
        let t = t.trim_matches(';').to_ascii_lowercase();
        // Apache: "-TLSv1" disables, "+TLSv1" or "TLSv1" enables; "all" includes TLSv1+ on modern httpd.
        if t.starts_with('-') {
            continue;
        }
        let t = t.trim_start_matches('+');
        if let Some((_, name)) = WEAK_TLS.iter().find(|(k, _)| *k == t) {
            if !v.contains(&name.to_string()) {
                v.push(name.to_string());
            }
        }
    }
    v
}

/// What one entry of an OpenSSL cipher list offers: a suite, or a keyword that
/// selects suites (openssl-ciphers(1), "CIPHER STRINGS").
fn cipher_list_entry(entry: &str) -> Vec<Algorithm> {
    match entry.to_ascii_lowercase().as_str() {
        // Suites without authentication, which use DH or ECDH.
        "anull" => return vec![alg::dh(None), alg::ecdh(None)],
        "enull" | "null" => return vec![alg::no_encryption()],
        _ => {}
    }
    let found = alg::identify_suite(entry);
    if entry.contains(['-', '_']) {
        return found;
    }
    // `SHA256` selects the suites with that MAC, not the digest.
    found.into_iter().filter(|a| a.primitive != Primitive::Hash).collect()
}

/// Parse TLS settings from nginx, Apache httpd and `openssl.cnf`.
pub fn scan_tls(path: &str, text: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut saw_tls = None;
    let mut saw_groups = false;
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let mut parts = line.splitn(2, |c: char| c.is_whitespace() || c == '=');
        let key = parts.next().unwrap_or("").to_ascii_lowercase();
        let value = parts
            .next()
            .unwrap_or("")
            .trim()
            .trim_start_matches('=')
            .split(';')
            .next()
            .unwrap_or("")
            .split(" #")
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches('"')
            .trim_matches('\'');
        let n = i + 1;
        match key.as_str() {
            // Protocol versions
            "ssl_protocols" | "sslprotocol" | "minprotocol" | "proxy_ssl_protocols" => {
                saw_tls.get_or_insert(n);
                let tokens: Vec<&str> = value.split_whitespace().collect();
                // openssl.cnf MinProtocol = TLSv1 means "TLSv1 and above".
                let weak = if key == "minprotocol" { weak_versions(&tokens[..tokens.len().min(1)]) } else { weak_versions(&tokens) };
                if !weak.is_empty() {
                    out.push(
                        Finding::new(
                            AssetKind::Protocol(ProtocolInfo {
                                protocol: "tls".into(),
                                directive: key.clone(),
                                offered: tokens.iter().map(|t| t.to_string()).collect(),
                                pq_offered: false,
                                classical_offered: false,
                                weak_versions: weak,
                            }),
                            None,
                            Usage::KeyEstablishment,
                            loc(path, n),
                            "config.tls.version",
                        )
                        .with_evidence(raw),
                    );
                }
            }
            // Cipher suites
            "ssl_ciphers" | "sslciphersuite" | "cipherstring" | "ciphersuites" | "proxy_ssl_ciphers" => {
                saw_tls.get_or_insert(n);
                // Apache httpd names the protocol first.
                let value = ["TLSv1.3 ", "SSL "].iter().find_map(|p| value.strip_prefix(p)).unwrap_or(value).trim();
                let value = value.trim_matches(['"', '\'']);
                let values: Vec<String> = value
                    .split([':', ',', ' '])
                    .map(str::trim)
                    .filter(|v| !v.is_empty() && !v.starts_with('!') && !v.starts_with('-') && !v.starts_with('@'))
                    .map(|v| v.trim_start_matches('+').to_string())
                    .collect();
                emit_list(
                    &mut out,
                    &Directive {
                        path,
                        line_no: n,
                        raw_line: raw,
                        protocol: "tls",
                        name: &key,
                        key_exchange: false,
                        detector: "config.tls.ciphers",
                        defaults: None,
                    },
                    &values,
                    cipher_list_entry,
                );
            }
            // Key-exchange groups
            "ssl_ecdh_curve" | "groups" | "curves" | "ssl_conf_command" | "sslopensslconfcmd" => {
                let value = if key == "ssl_conf_command" || key == "sslopensslconfcmd" {
                    let mut kv = value.splitn(2, char::is_whitespace);
                    let cmd = kv.next().unwrap_or("").to_ascii_lowercase();
                    if cmd != "groups" && cmd != "curves" {
                        continue;
                    }
                    kv.next().unwrap_or("").trim()
                } else {
                    value
                };
                if value.eq_ignore_ascii_case("auto") {
                    continue;
                }
                saw_tls.get_or_insert(n);
                saw_groups = true;
                let list = alg::tls_group_list(value.trim_matches(['"', '\'']));
                // An entry that breaks the syntax is not read, and said so.
                let mut values = list.names;
                values.extend(list.not_read);
                emit_list(
                    &mut out,
                    &Directive {
                        path,
                        line_no: n,
                        raw_line: raw,
                        protocol: "tls",
                        name: &key,
                        key_exchange: true,
                        detector: "config.tls.groups",
                        defaults: value.to_ascii_uppercase().contains("DEFAULT").then_some(BUILT_IN),
                    },
                    &values,
                    alg::identify_all,
                );
            }
            _ => {}
        }
    }
    if let (Some(first), false) = (saw_tls, saw_groups) {
        out.push(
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
                loc(path, first),
                "config.tls.groups-default",
            )
            .with_confidence(Confidence::Low)
            .with_evidence("TLS is configured but key-exchange groups are left to library defaults")
            .with_note("effective groups depend on the TLS library version: OpenSSL 3.5+ prefers X25519MLKEM768 by default, older releases are classical-only; confirm with a live handshake"),
        );
    }
    out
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
            "x25519-kyber-512r3-sha256-d00@amazon.com",
            "ecdh-nistp384-kyber-768r3-sha384-d00@openquantumsafe.org",
        ] {
            assert!(is_pq_kex_name(name), "{name}");
            assert_eq!(pq(name), alg::identify_all(name).iter().any(|a| a.status.is_pq_safe()), "{name}");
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
}
