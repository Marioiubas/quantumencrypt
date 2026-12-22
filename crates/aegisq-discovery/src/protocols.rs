//! Protocol configuration: OpenSSH, nginx, Apache httpd and OpenSSL config.
//!
//! The most important question for harvest-now-decrypt-later is "which key
//! exchanges does this endpoint offer?", so each key-exchange directive
//! becomes a protocol finding that records whether a post-quantum hybrid is
//! offered and whether a classical fallback remains.

use aegisq_core::algorithm::{self as alg, Algorithm, Primitive};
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
}

/// Emit one algorithm finding per identified value, plus a protocol finding
/// for key-exchange directives.
fn emit_list(out: &mut Vec<Finding>, d: &Directive, values: &[String]) {
    let Directive { path, line_no, raw_line, protocol, name: directive, key_exchange, detector } = *d;
    // These lists name signature algorithms, not key types: `ssh-rsa` is RSA
    // with SHA-1 (RFC 8332), which it is not as the type of a key.
    let signature =
        ["HostKeyAlgorithms", "PubkeyAcceptedAlgorithms", "CASignatureAlgorithms", "HostbasedAcceptedAlgorithms"].contains(&directive);
    let rsa_signatures = || {
        let offered = |name: &str| values.iter().any(|v| v.trim_start_matches('+').split("-cert-").next() == Some(name));
        let names = [("ssh-rsa", "SHA-1"), ("rsa-sha2-256", "SHA-256"), ("rsa-sha2-512", "SHA-512")];
        names.iter().filter(|(name, _)| offered(name)).map(|(name, hash)| format!("{name} ({hash})")).collect::<Vec<_>>().join(", ")
    };
    let mut seen_pq = false;
    let mut pq_offered = false;
    let mut classical_offered = false;
    let mut seen = std::collections::HashSet::new();
    for v in values {
        let v = v.trim_start_matches('+');
        // A certificate algorithm names the signature, so this is SHA-1 too.
        let v = if signature && v.starts_with("ssh-rsa-cert-") { "ssh-rsa" } else { v };
        for a in alg::identify_all(v) {
            let safe = a.status.is_pq_safe();
            if key_exchange && (a.primitive == Primitive::KeyAgree || a.primitive == Primitive::Kem) {
                pq_offered |= safe;
                classical_offered |= a.is_shor_breakable();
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
    if key_exchange {
        let mut f = Finding::new(
            AssetKind::Protocol(ProtocolInfo {
                protocol: protocol.into(),
                directive: directive.into(),
                offered: values.to_vec(),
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
        if values.iter().any(|v| v.starts_with('+')) {
            f = f.with_note("list is appended to the implementation defaults, which are not visible here");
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
        // A `-` before the list removes every name in it from the defaults
        // (sshd_config(5)): none of them is offered here.
        let list = if value.starts_with('-') { "" } else { value };
        let values: Vec<String> = list
            .split(',')
            .map(str::trim)
            .filter(|v| !v.is_empty() && !v.starts_with('-'))
            .map(|v| v.trim_start_matches('^').to_string())
            .collect();
        emit_list(
            &mut out,
            &Directive { path, line_no: i + 1, raw_line: raw, protocol: "ssh", name: directive, key_exchange: kex, detector: "config.ssh" },
            &values,
        );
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
            .trim()
            .trim_end_matches(';')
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
                let value = value.strip_prefix("TLSv1.3").map(str::trim).unwrap_or(value);
                let values: Vec<String> = value
                    .split([':', ',', ' '])
                    .map(str::trim)
                    .filter(|v| !v.is_empty() && !v.starts_with('!') && !v.starts_with('-') && !v.starts_with('@'))
                    .filter(|v| !v.chars().all(|c| c.is_ascii_uppercase() || c == '+') || v.contains('-'))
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
                    },
                    &values,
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
                let values: Vec<String> = value.split([':', ',']).map(str::trim).filter(|v| !v.is_empty()).map(String::from).collect();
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
                    },
                    &values,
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
