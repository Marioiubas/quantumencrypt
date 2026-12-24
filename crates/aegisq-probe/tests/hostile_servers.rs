//! Servers that do not answer, answer something else, answer slowly, or try
//! to get text or a key into the report that is not theirs (AI review of
//! 2026-12-23, U6). All of them listen on 127.0.0.1; certificates and
//! credentials are made up for each run.

use aegisq_core::untrusted::is_unsafe_char;
use aegisq_core::{AssetKind, Finding, ProtocolInfo, Usage};
use aegisq_probe::allow::{AllowList, Target};
use aegisq_probe::legacy::Verdict;
use aegisq_probe::{probe, tls, Outcome, ProbeOptions, ProbeResult, Resolver, TARGET_BUDGET_TIMEOUTS};
use rustls::crypto::{aws_lc_rs, CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::version::{TLS12, TLS13};
use rustls::{ServerConfig, ServerConnection, SupportedProtocolVersion};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

// --- Servers -------------------------------------------------------------------

/// What a server does with one connection.
#[derive(Clone)]
enum Act {
    Tls(Arc<ServerConfig>),
    /// Read the ClientHello, then send these bytes and close.
    Reply(Vec<u8>),
    /// Read the ClientHello and say nothing.
    Silence,
}

/// A server that does `acts[n]` with its n-th connection, and the last one
/// with every later connection. The probe's order is fixed: its five groups,
/// the PQ-capable client, TLS 1.2, TLS 1.0, TLS 1.1.
fn server(acts: Vec<Act>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for (n, sock) in listener.incoming().flatten().enumerate() {
            let act = acts[n.min(acts.len() - 1)].clone();
            std::thread::spawn(move || serve(act, sock));
        }
    });
    port
}

fn serve(act: Act, mut s: TcpStream) {
    s.set_read_timeout(Some(Duration::from_secs(20))).ok();
    match act {
        Act::Tls(cfg) => {
            let mut conn = ServerConnection::new(cfg).unwrap();
            while conn.is_handshaking() {
                if conn.complete_io(&mut s).is_err() {
                    return;
                }
            }
            let _ = std::io::copy(&mut s, &mut std::io::sink());
        }
        Act::Reply(bytes) => {
            let _ = s.read(&mut [0u8; 16384]);
            let _ = s.write_all(&bytes);
        }
        Act::Silence => {
            let _ = std::io::copy(&mut s, &mut std::io::sink());
        }
    }
}

const HANDSHAKE_FAILURE: [u8; 7] = [21, 3, 3, 0, 2, 2, 40];
const PROTOCOL_VERSION: [u8; 7] = [21, 3, 3, 0, 2, 2, 70];
const INTERNAL_ERROR: [u8; 7] = [21, 3, 3, 0, 2, 2, 80];

fn reply(b: &[u8]) -> Act {
    Act::Reply(b.to_vec())
}

/// A TLS 1.2 ServerHello choosing `suite`.
fn server_hello_12(suite: u16) -> Act {
    let mut r = vec![22, 3, 3, 0, 42, 2, 0, 0, 38, 3, 3];
    r.extend([7u8; 32]);
    r.push(0);
    r.extend(suite.to_be_bytes());
    r.push(0);
    Act::Reply(r)
}

fn config(
    groups: Vec<&'static dyn SupportedKxGroup>,
    versions: &[&'static SupportedProtocolVersion],
    chain: Vec<CertificateDer<'static>>,
    key: &rcgen::KeyPair,
) -> Arc<ServerConfig> {
    /// Hands out the certificate without checking that the key is its own.
    #[derive(Debug)]
    struct Fixed(Arc<CertifiedKey>);
    impl ResolvesServerCert for Fixed {
        fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            Some(self.0.clone())
        }
    }
    let provider = CryptoProvider { kx_groups: groups, ..aws_lc_rs::default_provider() };
    let key = provider.key_provider.load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()))).unwrap();
    Arc::new(
        ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(Fixed(Arc::new(CertifiedKey::new(chain, key))))),
    )
}

fn good(groups: Vec<&'static dyn SupportedKxGroup>, versions: &[&'static SupportedProtocolVersion]) -> Act {
    let ck = rcgen::generate_simple_self_signed(vec!["probe-test.local".into()]).unwrap();
    Act::Tls(config(groups, versions, vec![ck.cert.der().clone()], &ck.key_pair))
}

fn target(protocol: &str, host: &str, port: u16) -> String {
    format!("[[target]]\nhost = \"{host}\"\nport = {port}\nprotocol = \"{protocol}\"\n")
}

fn targets(text: &str) -> Vec<Target> {
    AllowList::from_toml(text).unwrap().select(&[]).unwrap()
}

fn run(protocol: &str, port: u16) -> ProbeResult {
    run_for(protocol, port, Duration::from_secs(5))
}

fn run_for(protocol: &str, port: u16, timeout: Duration) -> ProbeResult {
    probe(&targets(&target(protocol, "127.0.0.1", port)), &ProbeOptions { timeout, ..Default::default() })
}

fn summary(r: &ProbeResult) -> (&Finding, &ProtocolInfo) {
    r.findings
        .iter()
        .find_map(|f| match &f.asset {
            AssetKind::Protocol(p) if matches!(f.detector.as_str(), "probe.tls" | "probe.ssh") => Some((f, p)),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no summary: {:?}", r.warnings))
}

fn has_note(f: &Finding, part: &str) -> bool {
    f.notes.iter().any(|n| n.contains(part))
}

/// Everything of a result that reaches a report, the terminal or the audit log.
fn all_text(r: &ProbeResult) -> Vec<String> {
    let mut out = r.warnings.clone();
    out.extend(r.contacts.iter().filter_map(|c| c.detail.clone()));
    for f in &r.findings {
        out.push(f.evidence.clone());
        out.extend(f.notes.clone());
        out.push(asset_text(&f.asset));
    }
    out
}

/// The strings of an asset (`{:?}` would escape what the tests look for).
fn asset_text(a: &AssetKind) -> String {
    match a {
        AssetKind::Protocol(p) => format!("{} {} {}", p.directive, p.offered.join(" "), p.weak_versions.join(" ")),
        AssetKind::Certificate(c) => format!("{} {}", c.subject, c.issuer),
        _ => String::new(),
    }
}

use aws_lc_rs::kx_group::{SECP256R1, X25519, X25519MLKEM768};

// --- U6-F1: refused, or no answer ------------------------------------------------

/// Two hybrid groups work and the classical ones get no answer: the report
/// said "No action", since a failed handshake was taken for a refusal.
#[test]
fn a_group_without_an_answer_is_not_a_refused_group() {
    let names: Vec<String> = tls::probe_groups().iter().map(|g| format!("{:?}", g.name())).collect();
    assert_eq!(names.len(), 5, "{names:?}");
    for (failure, said) in [(reply(&[]), "closed"), (reply(&INTERNAL_ERROR), "InternalError"), (reply(b"HTTP/1.1 400\r\n\r\n"), "")] {
        let hybrid = good(vec![X25519MLKEM768, aws_lc_rs::kx_group::SECP256R1MLKEM768], &[&TLS13]);
        let mut acts = vec![hybrid.clone(), hybrid.clone(), failure.clone(), failure.clone(), failure, hybrid];
        acts.push(reply(&PROTOCOL_VERSION));
        let r = run("tls", server(acts));
        let (f, p) = summary(&r);
        assert!(p.pq_offered && p.classical_offered, "{p:?}");
        assert!(has_note(f, "acceptance of X25519") && has_note(f, "counted as offered"), "{:?}", f.notes);
        let w: Vec<&String> = r.warnings.iter().filter(|w| w.contains("not determined")).collect();
        assert_eq!(w.len(), 1, "one warning for one reason: {:?}", r.warnings);
        assert!(w[0].contains("X25519, ") && w[0].contains(said), "{w:?}");
        let policy = aegisq_policy::Policy::default();
        let assessed = aegisq_policy::assess_all(r.findings.clone(), &policy);
        let live = assessed.iter().find(|a| a.finding.detector == "probe.tls").unwrap();
        assert!(!live.assessment.recommendation.contains("No action"), "{live:?}");
    }
}

/// A server that does refuse them is still reported as such, without warnings.
#[test]
fn a_refused_group_is_a_refused_group() {
    let hybrid = good(vec![X25519MLKEM768], &[&TLS13]);
    for alert in [HANDSHAKE_FAILURE, PROTOCOL_VERSION] {
        let refuse = reply(&alert);
        let mut acts = vec![hybrid.clone()];
        acts.extend(vec![refuse; 4]);
        acts.push(hybrid.clone());
        acts.push(reply(&PROTOCOL_VERSION));
        let r = run("tls", server(acts));
        let (f, p) = summary(&r);
        assert!(p.pq_offered && !p.classical_offered, "{p:?} {:?}", f.notes);
        assert_eq!(p.offered, ["X25519MLKEM768"]);
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    }
}

/// TLS 1.2 with suites rustls does not have was reported as "no TLS 1.2".
#[test]
fn tls_1_2_with_static_rsa_is_accepted() {
    let hybrid = good(vec![X25519MLKEM768], &[&TLS13]);
    for (suite, name, algorithm, usage) in [
        (0x003c, "TLS_RSA_WITH_AES_128_CBC_SHA256", "RSA", Usage::KeyEstablishment),
        (0x0067, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", "FFDH", Usage::KeyEstablishment),
        (0x000a, "TLS_RSA_WITH_3DES_EDE_CBC_SHA", "3DES", Usage::DataEncryption),
    ] {
        let mut acts = vec![hybrid.clone(); 6];
        acts.push(server_hello_12(suite));
        acts.push(reply(&PROTOCOL_VERSION));
        let r = run("tls", server(acts));
        let (f, p) = summary(&r);
        assert!(p.classical_offered, "{p:?}");
        assert!(has_note(f, "TLS 1.2 is accepted") && has_note(f, name), "{:?}", f.notes);
        let found = r.findings.iter().any(|f| {
            f.detector == "probe.tls.suite" && f.usage == usage && f.algorithm.as_ref().is_some_and(|a| a.name.starts_with(algorithm))
        });
        assert!(found, "{name}: {:#?}", r.findings);
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    }
}

/// TLS 1.2 without an answer, or refused for the suites alone, is not "no".
#[test]
fn an_undetermined_tls_1_2_is_said_and_counted() {
    let hybrid = good(vec![X25519MLKEM768], &[&TLS13]);
    for (answer, said) in [(reply(&HANDSHAKE_FAILURE), "may accept TLS 1.2"), (reply(&[]), "")] {
        let mut acts = vec![hybrid.clone(); 6];
        acts.push(answer);
        acts.push(reply(&PROTOCOL_VERSION));
        let r = run("tls", server(acts));
        let (f, p) = summary(&r);
        assert!(p.pq_offered && p.classical_offered, "{p:?}");
        assert!(!has_note(f, "TLS 1.2 is accepted") && has_note(f, "acceptance of TLS 1.2 not determined"), "{:?}", f.notes);
        assert_eq!(r.warnings.len(), 1, "{:?}", r.warnings);
        assert!(r.warnings[0].contains("acceptance of TLS 1.2 not determined") && r.warnings[0].contains(said), "{:?}", r.warnings);
    }
}

/// The same for the versions before: a hybrid-only server whose TLS 1.0
/// check got no answer is not one without a classical key exchange.
#[test]
fn an_undetermined_tls_1_0_counts_as_classical() {
    let hybrid = good(vec![X25519MLKEM768], &[&TLS13]);
    let mut acts = vec![hybrid; 6];
    acts.extend([reply(&PROTOCOL_VERSION), reply(&[]), reply(&PROTOCOL_VERSION)]);
    let r = run("tls", server(acts));
    let (f, p) = summary(&r);
    assert!(p.classical_offered, "{:?}", f.notes);
    assert!(has_note(f, "TLS 1.0 acceptance not determined") && has_note(f, "counted as offered"), "{:?}", f.notes);
}

/// The PQ-capable client fails where single groups work: a warning, too.
#[test]
fn a_failed_pq_capable_client_is_a_warning() {
    let hybrid = good(vec![X25519MLKEM768, X25519], &[&TLS13]);
    let mut acts = vec![hybrid; 5];
    acts.extend([reply(&[]), reply(&PROTOCOL_VERSION)]);
    let r = run("tls", server(acts));
    assert!(!summary(&r).1.pq_offered);
    assert!(r.warnings.iter().any(|w| w.contains("PQ-capable client failed")), "{:?}", r.warnings);
}

/// A running `openssl s_server`, killed on drop.
struct SServer {
    child: Child,
    port: u16,
}

impl Drop for SServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// `openssl s_server` with a throwaway RSA key of `bits` and `args`, or `None`
/// without openssl (a failure under `AEGISQ_REQUIRE_INTEROP=1`, as in
/// `legacy_tls.rs`).
fn s_server(dir: &std::path::Path, bits: u32, v1: bool, args: &[&str]) -> Option<SServer> {
    let openssl = |args: &[&str]| {
        let mut c = Command::new("openssl");
        c.env("OPENSSL_CONF", "/dev/null").current_dir(dir).args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        c.status()
    };
    if openssl(&["version"]).is_err() {
        assert!(!std::env::var("AEGISQ_REQUIRE_INTEROP").is_ok_and(|v| v == "1"), "`openssl` is not installed");
        eprintln!("skipping: openssl is not installed");
        return None;
    }
    let size = format!("rsa_keygen_bits:{bits}");
    assert!(openssl(&["genpkey", "-algorithm", "RSA", "-pkeyopt", &size, "-out", "key.pem"]).unwrap().success());
    if v1 {
        // OpenSSL 3.5 makes version 3 unless told otherwise; 3.0 has no such
        // option, and makes version 1 from a request without extensions.
        let direct = ["req", "-x509", "-x509v1", "-key", "key.pem", "-subj", "/CN=v1.test", "-days", "30", "-out", "cert.pem"];
        if !openssl(&direct).unwrap().success() {
            assert!(openssl(&["req", "-new", "-key", "key.pem", "-subj", "/CN=v1.test", "-out", "req.pem"]).unwrap().success());
            assert!(openssl(&["x509", "-req", "-in", "req.pem", "-signkey", "key.pem", "-days", "30", "-out", "cert.pem"])
                .unwrap()
                .success());
        }
        let text = Command::new("openssl").current_dir(dir).args(["x509", "-in", "cert.pem", "-noout", "-text"]).output().unwrap();
        assert!(String::from_utf8_lossy(&text.stdout).contains("Version: 1 (0x0)"), "the certificate is not version 1");
    } else {
        let req = ["req", "-x509", "-key", "key.pem", "-subj", "/CN=v3.test", "-days", "30", "-out", "cert.pem"];
        assert!(openssl(&req).unwrap().success());
    }
    let mut child = Command::new("openssl")
        .env("OPENSSL_CONF", "/dev/null")
        .current_dir(dir)
        .args(["s_server", "-accept", "127.0.0.1:0", "-cert", "cert.pem", "-key", "key.pem"])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("start openssl s_server");
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    while !line.starts_with("ACCEPT ") {
        line.clear();
        assert!(out.read_line(&mut line).unwrap_or(0) > 0, "openssl s_server did not start");
    }
    std::thread::spawn(move || std::io::copy(&mut out, &mut std::io::sink()));
    Some(SServer { child, port: line.trim().rsplit(':').next().unwrap().parse().unwrap() })
}

/// A real TLS 1.2 server with static RSA only: no handshake of the probe can
/// succeed, and what the ServerHello shows is reported all the same.
#[test]
fn an_openssl_server_with_static_rsa_only_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let Some(s) = s_server(dir.path(), 2048, false, &["-tls1_2", "-cipher", "AES128-SHA256"]) else { return };
    let r = run("tls", s.port);
    let (f, p) = summary(&r);
    assert!(!p.pq_offered && p.classical_offered, "{p:?}");
    assert!(has_note(f, "TLS 1.2 is accepted (ServerHello choosing TLS_RSA_WITH_AES_128_CBC_SHA256)"), "{:?}", f.notes);
    assert_eq!(r.contacts[0].outcome, Outcome::Failed, "no handshake was completed");
    assert_eq!(r.stats.tls_handshakes, 0);
}

/// A server that wants a client certificate accepts TLS 1.2.
#[test]
fn an_openssl_server_that_requires_a_client_certificate_accepts_tls_1_2() {
    let dir = tempfile::tempdir().unwrap();
    let Some(s) = s_server(dir.path(), 2048, false, &["-tls1_2", "-Verify", "1", "-verify_return_error"]) else { return };
    let r = run("tls", s.port);
    let (f, p) = summary(&r);
    assert!(p.classical_offered && has_note(f, "TLS 1.2 is accepted"), "{:?}", f.notes);
    assert!(r.findings.iter().any(|f| matches!(f.asset, AssetKind::Certificate(_))), "its certificate is reported");
}

// --- U6-F6, U6-F10: certificates of handshakes that fail --------------------------

fn certificates(r: &ProbeResult) -> Vec<&Finding> {
    r.findings.iter().filter(|f| f.detector == "probe.tls.certificate").collect()
}

/// A server that presents a certificate whose key it does not hold must not
/// complete a handshake, and the report must not say that it did. (This
/// fails when the probe's verifier accepts signatures unchecked.)
#[test]
fn a_server_without_the_certificates_key_completes_no_handshake() {
    let shown = rcgen::generate_simple_self_signed(vec!["shown.test".into()]).unwrap();
    let held = rcgen::KeyPair::generate().unwrap();
    for version in [&TLS13, &TLS12] {
        let cfg = config(vec![X25519MLKEM768, X25519, SECP256R1], &[version], vec![shown.cert.der().clone()], &held);
        let port = server(vec![Act::Tls(cfg)]);
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let obs = tls::probe("127.0.0.1", &mut || TcpStream::connect(addr)).unwrap();
        assert_eq!(obs.successes(), 0, "{version:?}: {obs:?}");
        let why = obs.modern.as_ref().unwrap().as_ref().unwrap_err();
        assert!(why.contains("BadSignature") && why.contains("may not hold its key"), "{why}");
        if version.version == TLS13.version {
            assert!(!obs.groups[0].1.is_accepted() && matches!(obs.groups[0].1, Verdict::Unknown(_)), "{obs:?}");
        }

        let r = run("tls", port);
        assert_eq!((r.stats.tls_handshakes, r.contacts[0].outcome), (0, Outcome::Failed));
        assert!(!r.findings.iter().any(|f| f.detector == "probe.tls.group"), "{version:?}: a group was reported as accepted");
        let certs = certificates(&r);
        assert!(!certs.is_empty(), "the certificate is reported");
        assert!(certs.iter().all(|f| has_note(f, "nothing shows that the server holds its private key")), "{certs:?}");
    }
}

/// An RSA key under 2048 bits and an X.509 version 1 certificate are refused
/// by the TLS library, and used to be missing from the report.
#[test]
fn a_certificate_the_library_refuses_is_reported() {
    for (bits, v1, name) in [(1024, false, "RSA-1024"), (2048, true, "RSA-2048")] {
        let dir = tempfile::tempdir().unwrap();
        let args = ["-tls1_2", "-cipher", "DEFAULT:@SECLEVEL=0"];
        let Some(s) = s_server(dir.path(), bits, v1, &args) else { return };
        let r = run("tls", s.port);
        assert_eq!(r.contacts[0].outcome, Outcome::Failed);
        let certs = certificates(&r);
        let found = certs.iter().any(|f| f.algorithm.as_ref().is_some_and(|a| a.name == name));
        assert!(found, "{name}: {certs:#?} {:?}", r.warnings);
        assert!(certs.iter().all(|f| has_note(f, "no handshake with it was completed")), "{certs:?}");
    }
}

// --- U6-F2, U6-F11: text from servers ----------------------------------------------

/// Terminal escapes, a line break, a bidirectional override and markup.
const HOSTILE: &str = "x\u{1b}[31m\u{9b}2J\r\n\u{202e}y\u{200b}<script>";

fn assert_clean(r: &ProbeResult) {
    for t in all_text(r) {
        assert!(!t.contains(is_unsafe_char), "{t:?}");
    }
}

/// One server that sends `greeting` on connect and `replies` after what the
/// client sends.
fn talker(greeting: Vec<u8>, replies: Vec<Vec<u8>>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            s.set_read_timeout(Some(Duration::from_secs(5))).ok();
            let _ = s.write_all(&greeting);
            for r in &replies {
                let _ = s.read(&mut [0u8; 1024]);
                let _ = s.write_all(r);
            }
            let _ = s.read(&mut [0u8; 1024]);
        }
    });
    port
}

#[test]
fn a_hostile_certificate_name_is_cleaned() {
    let mut p = rcgen::CertificateParams::new(vec!["name.test".into()]).unwrap();
    p.distinguished_name = rcgen::DistinguishedName::new();
    p.distinguished_name.push(rcgen::DnType::CommonName, HOSTILE);
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = p.self_signed(&key).unwrap();
    let r = run("tls", server(vec![Act::Tls(config(vec![X25519], &[&TLS13], vec![cert.der().clone()], &key))]));
    assert!(all_text(&r).iter().any(|t| t.contains("<script>")), "the name is reported");
    assert_clean(&r);
}

#[test]
fn hostile_plaintext_replies_are_cleaned() {
    // A greeting that refuses, an EHLO refusal, and what STARTTLS gets.
    let line = HOSTILE.replace("\r\n", "\u{2028}");
    let smtp = |code: &str| format!("{code} {line}\r\n").into_bytes();
    let mut results = vec![
        run("smtp-starttls", talker(smtp("554"), vec![])),
        run("smtp-starttls", talker(smtp("220"), vec![smtp("502")])),
        run("smtp-starttls", talker(smtp("220"), vec![b"250-x\r\n250 STARTTLS\r\n".to_vec(), smtp("454")])),
    ];
    // ExtendedResponse, message ID 1, result code 52, no DN, the diagnostic.
    let d = HOSTILE.as_bytes();
    let mut op = vec![0x0a, 1, 52, 4, 0, 4, d.len() as u8];
    op.extend(d);
    let mut ldap = vec![0x30, op.len() as u8 + 5, 2, 1, 1, 0x78, op.len() as u8];
    ldap.extend(op);
    results.push(run("ldap-starttls", talker(vec![], vec![ldap])));
    let pg = [b"E\0\0\0\x40SFATAL\0M", HOSTILE.as_bytes(), b"\0\0"].concat();
    results.push(run("postgres-starttls", talker(vec![], vec![pg])));
    results.push(run("ssh", talker(format!("SSH-1.5-{line}\r\n").into_bytes(), vec![])));
    for r in &results {
        assert_eq!(r.contacts[0].outcome, Outcome::Failed);
        assert_eq!(r.warnings.len(), 1, "{:?}", r.warnings);
        assert_clean(r);
    }
    assert_eq!(results.iter().filter(|r| r.warnings[0].contains("<script>")).count(), 5, "{results:#?}");
}

/// An unencrypted SSH packet with a KEXINIT (RFC 4253 sections 6 and 7.1).
fn kexinit(kex: &str, macs: &str) -> Vec<u8> {
    let mut p = vec![20u8];
    p.extend([1u8; 16]);
    for l in [kex, "ssh-ed25519", "aes128-ctr", "aes128-ctr", macs, macs, "none", "none", "", ""] {
        p.extend((l.len() as u32).to_be_bytes());
        p.extend(l.as_bytes());
    }
    p.extend([0u8; 5]);
    let mut pad = 8 - (p.len() + 5) % 8;
    if pad < 4 {
        pad += 8;
    }
    let mut out = ((1 + p.len() + pad) as u32).to_be_bytes().to_vec();
    out.push(pad as u8);
    out.extend(p);
    out.extend(vec![0u8; pad]);
    out
}

#[test]
fn a_hostile_ssh_banner_is_cleaned_and_not_cut_short() {
    let long = "a b".repeat(60);
    let line = HOSTILE.replace("\r\n", "\u{2028}");
    let greeting = [format!("SSH-2.0-{line} {long} end\r\n").into_bytes(), kexinit("curve25519-sha256", "hmac-sha2-256")].concat();
    let r = run("ssh", talker(greeting, vec![]));
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    assert_clean(&r);
    assert!(has_note(summary(&r).0, "end)"), "{:?}", r.findings);
}

/// A name that contains a hybrid's name is not that hybrid.
#[test]
fn a_look_alike_hybrid_name_is_not_a_hybrid() {
    for name in ["notmlkem768x25519-sha256", "x-kyber-sidh-broken@evil.example", "mlkem768x25519-sha256-broken"] {
        let r = run("ssh", talker([&b"SSH-2.0-x\r\n"[..], &kexinit(name, "hmac-sha2-256")].concat(), vec![]));
        let (_, p) = summary(&r);
        assert!(!p.pq_offered, "{name} counts as post-quantum: {p:?}");
    }
}

/// The summary says what the probe did not check, whatever the certificate.
#[test]
fn the_summary_says_that_trust_was_not_validated() {
    let r = run("tls", server(vec![good(vec![X25519MLKEM768, X25519], &[&TLS13])]));
    assert!(has_note(summary(&r).0, "does not validate the server's certificate"), "{:?}", summary(&r).0.notes);
}

// --- U6-F3, U6-F4: time ------------------------------------------------------------

/// A name lookup without an answer ends with the target's budget, and the
/// next target is probed.
#[test]
fn a_name_lookup_that_hangs_ends_with_the_budget() {
    let resolver: Resolver = Arc::new(|_: &str, _| {
        std::thread::sleep(Duration::from_secs(30));
        Ok(vec![])
    });
    let port = talker([&b"SSH-2.0-x\r\n"[..], &kexinit("curve25519-sha256", "hmac-sha2-256")].concat(), vec![]);
    let list = target("tls", "slow.example", 443) + &target("ssh", "127.0.0.1", port);
    let timeout = Duration::from_secs(1);
    let t0 = Instant::now();
    let r = probe(&targets(&list), &ProbeOptions { timeout, resolver: Some(resolver), ..Default::default() });
    let took = t0.elapsed();
    assert!(took < timeout * (TARGET_BUDGET_TIMEOUTS + 4), "took {took:?}");
    assert_eq!(r.contacts[0].outcome, Outcome::Unresolved);
    assert!(r.contacts[0].detail.as_deref().is_some_and(|d| d.contains("time budget")), "{:?}", r.contacts[0]);
    assert!(r.warnings[0].contains("tls://slow.example:443"), "{:?}", r.warnings);
    assert_eq!(r.contacts[1].outcome, Outcome::Ok, "{:?}", r.warnings);
}

/// Lookups that never end do not pile up without a limit.
#[test]
fn lookups_without_an_answer_are_limited() {
    let started = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = started.clone();
    let resolver: Resolver = Arc::new(move |_: &str, _| {
        count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        std::thread::sleep(Duration::from_secs(60));
        Ok(vec![])
    });
    let n = aegisq_probe::MAX_WAITING_LOOKUPS + 6;
    let list: String = (0..n).map(|i| target("tls", &format!("h{i}.example"), 443)).collect();
    let r = probe(&targets(&list), &ProbeOptions { timeout: Duration::from_millis(5), resolver: Some(resolver), ..Default::default() });
    assert!(r.contacts.iter().all(|c| c.outcome == Outcome::Unresolved));
    assert!(r.warnings.last().unwrap().contains("not looked up"), "{:?}", r.warnings.last());
    assert_eq!(r.warnings.iter().filter(|w| w.contains("not looked up")).count(), 6);
    assert!(started.load(std::sync::atomic::Ordering::SeqCst) <= aegisq_probe::MAX_WAITING_LOOKUPS);
}

/// The first answer decides, and one that names no single host is refused
/// like such a pin: the second is not tried.
#[test]
fn a_dns_answer_that_names_no_host_is_not_contacted() {
    for ip in ["0.0.0.0", "::", "::ffff:0.0.0.0", "224.0.0.1", "255.255.255.255"] {
        let first: IpAddr = ip.parse().unwrap();
        let resolver: Resolver = Arc::new(move |_: &str, port| Ok(vec![(first, port).into(), ([127, 0, 0, 1], port).into()]));
        let trap = TcpListener::bind("127.0.0.1:0").unwrap();
        trap.set_nonblocking(true).unwrap();
        let list = target("ssh", "a.example", trap.local_addr().unwrap().port());
        let r = probe(&targets(&list), &ProbeOptions { resolver: Some(resolver), ..Default::default() });
        assert_eq!(r.contacts[0].outcome, Outcome::Unresolved, "{ip}");
        assert!(r.warnings[0].contains("does not name one host"), "{:?}", r.warnings);
        assert!(trap.accept().is_err(), "{ip}: contacted");
    }
}

/// A server or proxy that sends each reply just inside the timeout.
fn slow(replies: &'static [&'static [u8]], pause: Duration) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            std::thread::spawn(move || {
                for r in replies {
                    std::thread::sleep(pause);
                    if s.write_all(r).is_err() {
                        return;
                    }
                }
                let _ = std::io::copy(&mut s, &mut std::io::sink());
            });
        }
    });
    port
}

/// Each reply of a plaintext exchange got the whole timeout, so the last
/// exchange could run past the budget by its number of replies.
#[test]
fn slow_plaintext_exchanges_end_with_the_budget() {
    let timeout = Duration::from_secs(1);
    let pause = Duration::from_millis(850);
    // After the go-ahead the server says nothing: 3 replies and a timeout per
    // connection, so the second one starts with 0.4 timeouts left.
    let smtp = slow(&[b"220 mx\r\n", b"250-mx\r\n250 STARTTLS\r\n", b"220 go\r\n"], pause);
    let socks = slow(&[&[5, 2], &[1, 0], &[5, 0, 0, 1, 127, 0, 0, 1, 0, 1]], pause);
    std::env::set_var("AEGISQ_HOSTILE_SLOW_USER", "slow-user-name");
    std::env::set_var("AEGISQ_HOSTILE_SLOW_PASS", "slow-pass-word");
    let proxied = target("tls", "127.0.0.1", 9)
        + "proxy = \"p\"\n\n[[proxy]]\nname = \"p\"\nprotocol = \"socks5\"\nhost = \"127.0.0.1\"\n"
        + &format!("port = {socks}\nusername_env = \"AEGISQ_HOSTILE_SLOW_USER\"\npassword_env = \"AEGISQ_HOSTILE_SLOW_PASS\"\n");
    for list in [target("smtp-starttls", "127.0.0.1", smtp), proxied] {
        let t0 = Instant::now();
        let r = probe(&targets(&list), &ProbeOptions { timeout, ..Default::default() });
        let took = t0.elapsed();
        assert!(took < timeout * TARGET_BUDGET_TIMEOUTS + timeout * 3 / 4, "took {took:?}: {:?}", r.warnings);
        assert_eq!(r.contacts[0].outcome, Outcome::Failed, "{:?}", r.contacts);
        assert!(r.warnings[0].contains("time budget"), "{:?}", r.warnings);
        assert!(r.findings.is_empty());
    }
}

/// TLS handshakes that ran out of budget half way report nothing, not what
/// the first of them showed.
#[test]
fn a_target_cut_short_by_the_budget_reports_nothing() {
    let r = run_for("tls", server(vec![good(vec![X25519MLKEM768], &[&TLS13]), Act::Silence]), Duration::from_millis(500));
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert!(r.warnings[0].contains("time budget"), "{:?}", r.warnings);
}

// --- U6-F9: the proxy's credentials ---------------------------------------------------

/// What answers behind the proxy, or the proxy itself, sends the credentials
/// back in every field it can.
#[test]
fn echoed_proxy_credentials_reach_no_output() {
    const USER: &str = "Bastion-Reader";
    const PASS: &str = "wisteria-plum-41";
    std::env::set_var("AEGISQ_HOSTILE_ECHO_USER", USER);
    std::env::set_var("AEGISQ_HOSTILE_ECHO_PASS", PASS);
    let through = |protocol: &str, answer: Vec<u8>| {
        // The proxy's own replies, then the target's bytes.
        let port = talker(vec![], vec![vec![5, 2], vec![1, 0], [&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1][..], &answer].concat()]);
        let list = target(protocol, "10.0.0.5", 22)
            + "proxy = \"p\"\n\n[[proxy]]\nname = \"p\"\nprotocol = \"socks5\"\nhost = \"127.0.0.1\"\n"
            + &format!("port = {port}\nusername_env = \"AEGISQ_HOSTILE_ECHO_USER\"\npassword_env = \"AEGISQ_HOSTILE_ECHO_PASS\"\n");
        probe(&targets(&list), &ProbeOptions::default())
    };
    let (lower, upper) = (PASS.to_ascii_lowercase(), PASS.to_ascii_uppercase());
    let banner = format!("SSH-2.0-{USER}_{upper} {}\r\n", &PASS[3..12]).into_bytes();
    let offered = through("ssh", [banner, kexinit(&format!("curve25519-sha256,{lower}@{USER}"), "hmac-md5")].concat());
    assert_eq!(offered.contacts[0].outcome, Outcome::Ok, "{:?}", offered.warnings);
    let found = |name: &str| offered.findings.iter().any(|f| f.algorithm.as_ref().is_some_and(|a| a.name == name));
    assert!(found("HMAC-MD5"), "nothing is hidden from the classification: {:?}", offered.findings);
    assert!(all_text(&offered).iter().any(|t| t.contains("[REDACTED]")));

    let refused = through("smtp-starttls", format!("554 {USER}:{PASS} {}{PASS}\r\n", "x".repeat(40)).into_bytes());
    assert_eq!(refused.contacts[0].outcome, Outcome::Failed, "{:?}", refused.warnings);
    assert!(refused.warnings[0].contains("554 [REDACTED]:[REDACTED]"), "{:?}", refused.warnings);
    for r in [&offered, &refused] {
        for t in all_text(r) {
            let t = t.to_ascii_lowercase();
            for secret in [USER.to_ascii_lowercase(), lower.clone()] {
                for i in 0..=secret.len() - 8 {
                    assert!(!t.contains(&secret[i..i + 8]), "{t}");
                }
            }
        }
    }
}
