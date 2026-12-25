//! Protocol versions that code asks for by name (`tls.VersionTLS10`,
//! `SSLContext.getInstance("SSLv3")`). Only the deprecated ones are reported,
//! as a protocol setting rather than an algorithm, like the version
//! directives of a server's configuration.
//!
//! A version that code compares with, takes out of a set or lists in a table
//! is not one that it offers: the rules name the setting it is given to, and
//! [`offered`] drops the comparisons and removals that are left.

use super::{Lang, Regex};
use aegisq_core::finding::ProtocolInfo;
use aegisq_core::{AssetKind, Finding, Location, Usage};
use std::sync::LazyLock;

/// A setting that takes protocol versions.
struct Setting {
    id: &'static str,
    lang: Lang,
    /// The name findings give the setting.
    directive: &'static str,
    re: &'static str,
}

const fn s(id: &'static str, lang: Lang, directive: &'static str, re: &'static str) -> Setting {
    Setting { id, lang, directive, re }
}

/// The versions are what the group `v` holds, one or a list.
const SETTINGS: &[Setting] = &[
    s("py.tls.version", Lang::Python, "ssl protocol", r"\bssl\.PROTOCOL_(?P<v>SSLv2|SSLv3|TLSv1_1|TLSv1)\b"),
    s(
        "py.tls.version",
        Lang::Python,
        "minimum_version/maximum_version",
        r"\b(?:minimum|maximum)_version\s*=\s*(?:ssl\.)?TLSVersion\.(?P<v>SSLv3|TLSv1_1|TLSv1)\b",
    ),
    s("jvm.tls.version", Lang::Jvm, "SSLContext.getInstance", r#"\bSSLContext\.getInstance\(\s*"(?P<v>[^"]+)""#),
    s("jvm.tls.version", Lang::Jvm, "setEnabledProtocols", r"\.setEnabledProtocols\((?P<v>[^;]*?)\)"),
    s("go.tls.version", Lang::Go, "MinVersion/MaxVersion", r"\b(?:Min|Max)Version\s*[:=]\s*tls\.Version(?P<v>SSL30|TLS10|TLS11)\b"),
    s("js.tls.version", Lang::Js, "minVersion/maxVersion", r#"\b(?:min|max)Version['"]?\s*[:=]\s*['"](?P<v>TLSv1(?:\.1)?)['"]"#),
    s(
        "js.tls.version",
        Lang::Js,
        "secureProtocol",
        r#"\bsecureProtocol['"]?\s*[:=]\s*['"](?P<v>SSLv2|SSLv3|TLSv1_1|TLSv1)(?:_client|_server)?_method['"]"#,
    ),
    s(
        "c.tls.version",
        Lang::C,
        "SSL_CTX_set_min_proto_version",
        concat!(r"\bSSL(?:_CTX)?_set_(?:min|max)_proto_version\(", arg!(), r"\s*(?P<v>SSL3|TLS1_1|TLS1)_VERSION\b"),
    ),
    s("c.tls.version", Lang::C, "SSL_CTX_new", r"\bSSL_CTX_new\(\s*(?P<v>SSLv2|SSLv3|TLSv1_1|TLSv1)(?:_client|_server)?_method\(\)"),
    s("cs.tls.version", Lang::CSharp, "SslProtocols", r"\bSslProtocols\.(?P<v>Ssl2|Ssl3|Tls11|Tls)\b"),
    s("cs.tls.version", Lang::CSharp, "SecurityProtocolType", r"\bSecurityProtocolType\.(?P<v>Ssl3|Tls11|Tls)\b"),
];

static COMPILED: LazyLock<Vec<(&'static Setting, Regex)>> =
    LazyLock::new(|| SETTINGS.iter().map(|s| (s, Regex::new(s.re).expect("protocol-version pattern compiles"))).collect());

/// The deprecated version that `token` names, as reports name it.
fn weak(token: &str) -> Option<&'static str> {
    Some(match token {
        "SSLv2" | "Ssl2" => "SSLv2",
        "SSLv3" | "SSL30" | "SSL3" | "Ssl3" => "SSLv3",
        "TLSv1" | "TLSv1.0" | "TLS10" | "TLS1" | "Tls" => "TLSv1.0",
        "TLSv1.1" | "TLSv1_1" | "TLS11" | "TLS1_1" | "Tls11" => "TLSv1.1",
        _ => return None,
    })
}

/// Whether the version at the end of `before` is offered there, and not
/// compared with (`p == SslProtocols.Tls`) or removed (`p &= ~SslProtocols.Tls`).
fn offered(before: &str) -> bool {
    // Up to the start of a qualified name.
    let before = before.trim_end_matches(|c: char| c.is_alphanumeric() || matches!(c, '_' | '.')).trim_end().trim_end_matches('(');
    let before = before.trim_end();
    !["==", "!=", "~", "case", " is", " not"].iter().any(|k| before.ends_with(k))
}

/// The deprecated versions that `text` offers: where each stands, and the
/// finding for it, without a line.
pub(super) fn scan(lang: Lang, rel_path: &str, text: &str) -> Vec<(usize, &'static str, Finding)> {
    let mut out = Vec::new();
    // Every setting has a version in it.
    if !["SSL", "TLS", "Ssl", "Tls"].iter().any(|v| text.contains(v)) {
        return out;
    }
    for (s, re) in COMPILED.iter().filter(|(s, _)| s.lang == lang) {
        for caps in re.captures_iter(text) {
            let (Some(all), Some(v)) = (caps.get(0), caps.name("v")) else { continue };
            if !offered(&text[..all.start()]) {
                continue;
            }
            let tokens: Vec<&str> = v.as_str().split(|c: char| !(c.is_alphanumeric() || matches!(c, '.' | '_'))).collect();
            for version in tokens.into_iter().filter_map(weak) {
                let info = ProtocolInfo {
                    protocol: "tls".into(),
                    directive: s.directive.into(),
                    offered: vec![version.into()],
                    pq_offered: false,
                    classical_offered: false,
                    weak_versions: vec![version.into()],
                };
                let loc = Location { path: rel_path.to_string(), line: None };
                out.push((all.start(), version, Finding::new(AssetKind::Protocol(info), None, Usage::KeyEstablishment, loc, s.id)));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::{scan_source, Lang};
    use aegisq_core::AssetKind;

    fn versions(lang: Lang, src: &str) -> Vec<(usize, String)> {
        let weak = |f: aegisq_core::Finding| match f.asset {
            AssetKind::Protocol(p) => Some((f.location.line.unwrap(), p.weak_versions.join(" "))),
            _ => None,
        };
        scan_source(lang, "x", src).into_iter().filter_map(weak).collect()
    }

    #[test]
    fn deprecated_versions_that_are_offered_are_reported() {
        for (lang, src, version) in [
            (Lang::Go, "c := &tls.Config{MinVersion: tls.VersionTLS10}", "TLSv1.0"),
            (Lang::Go, "c.MinVersion = tls.VersionSSL30", "SSLv3"),
            (Lang::Js, "https.createServer({ minVersion: 'TLSv1' })", "TLSv1.0"),
            (Lang::Js, "tls.connect({ secureProtocol: \"TLSv1_1_method\" })", "TLSv1.1"),
            (Lang::Jvm, "SSLContext c = SSLContext.getInstance(\"SSLv3\");", "SSLv3"),
            (Lang::Jvm, "s.setEnabledProtocols(new String[] {\"TLSv1.2\", \"TLSv1.1\"});", "TLSv1.1"),
            (Lang::CSharp, "h.SslProtocols = SslProtocols.Tls11 | SslProtocols.Tls12;", "TLSv1.1"),
            (Lang::CSharp, "ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls;", "TLSv1.0"),
            (Lang::Python, "ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)", "TLSv1.0"),
            (Lang::Python, "ctx.minimum_version = ssl.TLSVersion.TLSv1_1", "TLSv1.1"),
            (Lang::C, "SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION);", "TLSv1.0"),
            (Lang::C, "ctx = SSL_CTX_new(SSLv3_client_method());", "SSLv3"),
        ] {
            assert_eq!(versions(lang, src), [(1, version.to_string())], "{src}");
        }
    }

    #[test]
    fn a_version_that_is_current_compared_or_removed_is_not() {
        for (lang, src) in [
            (Lang::Go, "c := &tls.Config{MinVersion: tls.VersionTLS12}"),
            (Lang::Go, "case tls.VersionTLS10:\n\treturn \"TLS 1.0\""),
            (Lang::Go, "if s.Version < tls.VersionTLS11 {"),
            (Lang::Js, "tls.connect({ minVersion: 'TLSv1.2' })"),
            (Lang::Js, "if (socket.getProtocol() === 'TLSv1') reject();"),
            (Lang::Jvm, "SSLContext c = SSLContext.getInstance(\"TLSv1.2\");"),
            (Lang::Jvm, "SSLContext c = SSLContext.getInstance(\"TLS\");"),
            (Lang::Jvm, "// SSLContext.getInstance(\"SSLv3\")"),
            (Lang::CSharp, "h.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;"),
            (Lang::CSharp, "p &= ~SslProtocols.Tls11;"),
            (Lang::CSharp, "if (s.SslProtocol == System.Security.Authentication.SslProtocols.Tls) Fail();"),
            (Lang::Python, "ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)"),
            (Lang::Python, "ctx.options |= ssl.OP_NO_TLSv1"),
            (Lang::C, "SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);"),
            (Lang::C, "if (SSL_version(s) == TLS1_VERSION) return 0;"),
        ] {
            assert_eq!(versions(lang, src), [], "{src}");
        }
    }
}
