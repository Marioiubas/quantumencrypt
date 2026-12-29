//! Servers that do not answer, answer something else, answer slowly, or try
//! to get text or a key into the report that is not theirs (AI reviews of
//! 2026-12-23, U6, and of 2026-12-24, U6b). All of them listen on 127.0.0.1; certificates and
//! credentials are made up for each run.

use aegisq_core::untrusted::is_unsafe_char;
use aegisq_core::{AssetKind, Finding, ProtocolInfo, Usage};
use aegisq_probe::allow::{AllowList, Target};
use aegisq_probe::legacy::Verdict;
use aegisq_probe::{probe, tls, GapKind, Outcome, ProbeOptions, ProbeResult, Resolver, TARGET_BUDGET_TIMEOUTS};
use rustls::crypto::{aws_lc_rs, CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::version::{TLS12, TLS13};
use rustls::{ServerConfig, ServerConnection, SupportedProtocolVersion};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, PoisonError, RwLock};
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
    /// Send the first flight of a TLS handshake; then close (`true`) or say
    /// nothing more.
    FirstFlight(Arc<ServerConfig>, bool),
}

/// A server that does `acts[n]` with its n-th connection, and the last one
/// with every later connection. The probe's order is fixed: its five groups,
/// the PQ-capable client, TLS 1.2, TLS 1.0, TLS 1.1. After these it may ask
/// for a certificate of the other kind of key, and the answer is that there
/// is none; `second_certificate.rs` is about that.
fn server(acts: Vec<Act>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for (n, sock) in listener.incoming().flatten().enumerate() {
            let act = if n < CHECKS { acts[n.min(acts.len() - 1)].clone() } else { reply(&HANDSHAKE_FAILURE) };
            std::thread::spawn(move || serve(act, sock));
        }
    });
    port
}

/// The connections of the probe before it asks for another certificate.
const CHECKS: usize = 9;

/// Held to start a program (`write`), and by a test that needs a port to be
/// closed at once (`read`). A new process has a copy of every open socket of
/// this one until its program runs, so for that moment a port that a server
/// has closed still takes a connection, and then resets it.
static STARTS: RwLock<()> = RwLock::new(());

/// The same, but it takes only as many connections as it has `acts` and then
/// no longer listens, as a limit on the connection rate looks from outside.
/// The test holds [`STARTS`].
fn limited_server(acts: Vec<Act>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut listener = Some(listener);
        let last = acts.len() - 1;
        for (n, act) in acts.into_iter().enumerate() {
            let (sock, _) = listener.as_ref().unwrap().accept().unwrap();
            if n == last {
                // Before the answer, so that the next connection is refused.
                listener = None;
            }
            std::thread::spawn(move || serve(act, sock));
        }
    });
    port
}

/// A mail server that offers STARTTLS on its first `acts.len()` connections
/// and does `acts[n]` after it, and has too many connections from then on.
fn mail_server(acts: Vec<Act>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for (n, mut s) in listener.incoming().flatten().enumerate() {
            let Some(act) = acts.get(n).cloned() else {
                let _ = s.write_all(b"421 too many connections\r\n");
                let _ = std::io::copy(&mut s, &mut std::io::sink());
                continue;
            };
            std::thread::spawn(move || {
                for reply in [&b"220 mx\r\n"[..], b"250-mx\r\n250 STARTTLS\r\n", b"220 go\r\n"] {
                    let _ = s.write_all(reply);
                    if !reply.starts_with(b"220 go") {
                        let _ = s.read(&mut [0u8; 512]);
                    }
                }
                serve(act, s);
            });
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
        Act::FirstFlight(cfg, close) => {
            let mut conn = ServerConnection::new(cfg).unwrap();
            while !conn.wants_write() {
                if conn.read_tls(&mut s).unwrap_or(0) == 0 || conn.process_new_packets().is_err() {
                    return;
                }
            }
            while conn.wants_write() {
                if conn.write_tls(&mut s).is_err() {
                    return;
                }
            }
            if !close {
                let _ = std::io::copy(&mut s, &mut std::io::sink());
            }
        }
    }
}

const HANDSHAKE_FAILURE: [u8; 7] = [21, 3, 3, 0, 2, 2, 40];
const PROTOCOL_VERSION: [u8; 7] = [21, 3, 3, 0, 2, 2, 70];
const INTERNAL_ERROR: [u8; 7] = [21, 3, 3, 0, 2, 2, 80];

fn reply(b: &[u8]) -> Act {
    Act::Reply(b.to_vec())
}

/// A TLS 1.2 ServerHello choosing `suite`, and the certificate after it.
fn server_hello_12(suite: u16) -> Act {
    let Act::Reply(mut r) = server_hello(0x0303, suite) else { unreachable!() };
    let cert = CERTIFICATE_12.get_or_init(|| self_signed("tls12.test").0.to_vec());
    let sized = |b: &[u8]| [&(b.len() as u32).to_be_bytes()[1..], b].concat();
    let message = [&[11][..], &sized(&sized(&sized(cert)))].concat();
    r.extend([22, 3, 3]);
    r.extend((message.len() as u16).to_be_bytes());
    r.extend(message);
    Act::Reply(r)
}

static CERTIFICATE_12: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();

/// A ServerHello for `version`.
fn server_hello(version: u16, suite: u16) -> Act {
    let [major, minor] = version.to_be_bytes();
    let mut r = vec![22, 3, minor.min(3), 0, 42, 2, 0, 0, 38, major, minor];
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
    let openssl = |args: &[&str]| openssl(dir, args);
    if !has_openssl(dir) {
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
        let _starts = STARTS.write().unwrap_or_else(PoisonError::into_inner);
        let text = Command::new("openssl").current_dir(dir).args(["x509", "-in", "cert.pem", "-noout", "-text"]).output().unwrap();
        assert!(String::from_utf8_lossy(&text.stdout).contains("Version: 1 (0x0)"), "the certificate is not version 1");
    } else {
        let req = ["req", "-x509", "-key", "key.pem", "-subj", "/CN=v3.test", "-days", "30", "-out", "cert.pem"];
        assert!(openssl(&req).unwrap().success());
    }
    Some(start_s_server(dir, args))
}

fn openssl(dir: &std::path::Path, args: &[&str]) -> std::io::Result<std::process::ExitStatus> {
    let mut c = Command::new("openssl");
    c.env("OPENSSL_CONF", "/dev/null").current_dir(dir).args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    let _starts = STARTS.write().unwrap_or_else(PoisonError::into_inner);
    c.status()
}

fn has_openssl(dir: &std::path::Path) -> bool {
    let found = openssl(dir, &["version"]).is_ok();
    if !found {
        assert!(!std::env::var("AEGISQ_REQUIRE_INTEROP").is_ok_and(|v| v == "1"), "`openssl` is not installed");
        eprintln!("skipping: openssl is not installed");
    }
    found
}

/// `openssl s_server` with the `cert.pem` and `key.pem` in `dir`.
fn start_s_server(dir: &std::path::Path, args: &[&str]) -> SServer {
    let starts = STARTS.write().unwrap_or_else(PoisonError::into_inner);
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
    drop(starts);
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    while !line.starts_with("ACCEPT ") {
        line.clear();
        assert!(out.read_line(&mut line).unwrap_or(0) > 0, "openssl s_server did not start");
    }
    std::thread::spawn(move || std::io::copy(&mut out, &mut std::io::sink()));
    SServer { child, port: line.trim().rsplit(':').next().unwrap().parse().unwrap() }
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
        let addr = SocketAddr::from(([127, 0, 0, 1], server(vec![Act::Tls(cfg.clone())])));
        let obs = tls::probe("127.0.0.1", &mut || TcpStream::connect(addr)).unwrap();
        assert_eq!(obs.successes(), 0, "{version:?}: {obs:?}");
        let why = obs.modern.as_ref().unwrap().as_ref().unwrap_err();
        let why = &why.why;
        assert!(why.contains("BadSignature") && why.contains("may not hold its key"), "{why}");
        if version.version == TLS13.version {
            assert!(!obs.groups[0].1.is_accepted() && matches!(obs.groups[0].1, Verdict::Unknown(_)), "{obs:?}");
        }

        let r = run("tls", server(vec![Act::Tls(cfg)]));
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
    kexinit_of(kex, "ssh-ed25519", macs)
}

fn kexinit_of(kex: &str, hosts: &str, macs: &str) -> Vec<u8> {
    let mut p = vec![20u8];
    p.extend([1u8; 16]);
    for l in [kex, hosts, "aes128-ctr", "aes128-ctr", macs, macs, "none", "none", "", ""] {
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

/// TLS handshakes that ran out of budget half way: what the first of them
/// showed is reported, and the rest is not determined. (It was all dropped.)
#[test]
fn a_target_cut_short_by_the_budget_keeps_what_was_seen() {
    let r = run_for("tls", server(vec![good(vec![X25519MLKEM768], &[&TLS13]), Act::Silence]), Duration::from_millis(500));
    assert_eq!(r.contacts[0].outcome, Outcome::Ok, "{:?}", r.warnings);
    assert!(accepts(&r, "X25519MLKEM768") && !certificates(&r).is_empty(), "{:?}", r.findings);
    assert!(summary(&r).1.classical_offered, "nothing is ruled out");
    assert!(r.warnings.iter().any(|w| w.contains("time budget")), "{:?}", r.warnings);
    assert!(r.gaps.len() > 1, "{:?}", r.gaps);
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

/// U6-adv-7: a key size is the one part of an algorithm's name that comes
/// from the server, so a password of digits came back as `RSA-31415926`.
#[test]
fn a_password_of_digits_does_not_come_back_as_a_key_size() {
    std::env::set_var("AEGISQ_HOSTILE_DIGITS_USER", "bastion");
    let ssh = |pass: &str, hosts: &str| {
        std::env::set_var("AEGISQ_HOSTILE_DIGITS_PASS", pass);
        let answer = [&b"SSH-2.0-x\r\n"[..], &kexinit_of("curve25519-sha256", hosts, "hmac-sha2-256")].concat();
        let port = talker(vec![], vec![vec![5, 2], vec![1, 0], [&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1][..], &answer].concat()]);
        let list = target("ssh", "10.0.0.5", 22)
            + "proxy = \"p\"\n\n[[proxy]]\nname = \"p\"\nprotocol = \"socks5\"\nhost = \"127.0.0.1\"\n"
            + &format!("port = {port}\nusername_env = \"AEGISQ_HOSTILE_DIGITS_USER\"\npassword_env = \"AEGISQ_HOSTILE_DIGITS_PASS\"\n");
        probe(&targets(&list), &ProbeOptions::default())
    };
    // Above 65,536 bits a number is no size of a key, and the name has none.
    for (pass, name) in [("31415", "RSA-[REDACTED]"), ("31415926", "RSA")] {
        let r = ssh(pass, &format!("rsa{pass}"));
        let shown = format!("{:?}", r.findings);
        assert!(!shown.contains(pass), "{shown}");
        let a = r.findings.iter().filter_map(|f| f.algorithm.as_ref()).find(|a| a.name.starts_with("RSA")).unwrap();
        assert_eq!((a.name.as_str(), a.status), (name, aegisq_core::QuantumStatus::QuantumVulnerable));
    }
    // A usual size stays: a rule about RSA-1024 must find it.
    let r = ssh("1024", "rsa1024");
    assert!(r.findings.iter().any(|f| f.algorithm.as_ref().is_some_and(|a| a.name == "RSA-1024")), "{:?}", r.findings);
}

// --- U6b-1: a later connection that is not made --------------------------------------

/// Whether a finding of the result names the `group`.
fn accepts(r: &ProbeResult, group: &str) -> bool {
    r.findings.iter().any(|f| f.detector == "probe.tls.group" && f.evidence.contains(group))
}

/// A server that stops listening after `n` connections was "unreachable",
/// and everything it had shown was dropped.
#[test]
fn a_refused_later_connection_takes_nothing_back() {
    let _no_starts = STARTS.read().unwrap_or_else(PoisonError::into_inner);
    let classical = good(vec![X25519, SECP256R1], &[&TLS13]);
    for n in 3..=10 {
        let mut acts = vec![classical.clone(); 6];
        acts.extend(vec![reply(&PROTOCOL_VERSION); 3]);
        // No certificate for RSA.
        acts.push(reply(&HANDSHAKE_FAILURE));
        acts.truncate(n);
        let r = run("tls", limited_server(acts));
        assert_eq!(r.contacts[0].outcome, Outcome::Ok, "{n}: {:?}", r.warnings);
        assert_eq!(r.stats.reachable, 1);
        assert!(accepts(&r, "X25519"), "{n}: {:?}", r.findings);
        assert_eq!(accepts(&r, "secp256r1"), n >= 4, "{n}");
        assert!(!certificates(&r).is_empty(), "{n}: the certificate is kept");
        let (f, p) = summary(&r);
        assert!(!p.pq_offered && p.classical_offered);
        // What was not asked is said to be open, not to be refused.
        let refused = r.warnings.iter().filter(|w| w.contains("could not connect")).count();
        assert_eq!(refused > 0, n < 10, "{n}: {:?}", r.warnings);
        assert_eq!(r.gaps.is_empty(), n == 10, "{n}: {:?}", r.gaps);
        assert_eq!(has_note(f, "TLS 1.0 and TLS 1.1 are not accepted"), n >= 9, "{n}: {:?}", f.notes);
    }
    // Nothing was ever seen: unreachable, as before.
    let closed = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let r = run("tls", closed);
    assert_eq!((r.contacts[0].outcome, r.findings.len(), r.gaps.len()), (Outcome::Unreachable, 0, 1), "{:?}", r.warnings);
    assert_eq!(r.gaps[0].kind, GapKind::Target);
}

/// The same with a STARTTLS exchange that is refused.
#[test]
fn a_refused_later_starttls_takes_nothing_back() {
    let r = run("smtp-starttls", mail_server(vec![good(vec![X25519MLKEM768, X25519], &[&TLS13]); 5]));
    assert_eq!(r.contacts[0].outcome, Outcome::Ok, "{:?}", r.warnings);
    assert!(accepts(&r, "X25519MLKEM768") && accepts(&r, "only X25519"), "{:?}", r.findings);
    let (f, p) = summary(&r);
    assert!(p.classical_offered && has_note(f, "acceptance of TLS 1.2 not determined"), "{:?}", f.notes);
    assert!(r.warnings.iter().any(|w| w.contains("421 too many connections")), "{:?}", r.warnings);
    assert!(r.gaps.iter().any(|g| g.kind == GapKind::Check), "{:?}", r.gaps);
}

// --- U6b-2: an older version than the one offered --------------------------------------

fn weak_versions(r: &ProbeResult) -> Vec<String> {
    let found = r.findings.iter().filter(|f| f.detector == "probe.tls.version").map(|f| match &f.asset {
        AssetKind::Protocol(p) => p.weak_versions.clone(),
        _ => panic!("{f:?}"),
    });
    found.flatten().collect()
}

/// Every ClientHello of the probe that is answered with SSL 3.0, TLS 1.0 or
/// TLS 1.1 shows that the server uses that version, also beside a hybrid
/// group. It was read as "not accepted", and the hybrid server as "No action".
#[test]
fn an_older_version_in_any_answer_is_reported() {
    let hybrid = good(vec![X25519MLKEM768], &[&TLS13]);
    for (version, name) in [(0x0300, "SSLv3"), (0x0301, "TLSv1.0"), (0x0302, "TLSv1.1")] {
        for at in 0..9 {
            // An answer to the TLS 1.0 hello can only be older than that.
            if (at == 7 && version > 0x0300) || (at == 8 && version > 0x0301) {
                continue;
            }
            let mut acts = vec![hybrid.clone(); 6];
            acts.extend(vec![reply(&PROTOCOL_VERSION); 3]);
            acts[at] = server_hello(version, 0x002f);
            let r = run("tls", server(acts));
            assert_eq!(weak_versions(&r), [name], "connection {at}: {:?} {:?}", r.warnings, r.findings);
            let (f, p) = summary(&r);
            assert!(p.classical_offered, "connection {at}: {:?}", f.notes);
            assert!(r.gaps.is_empty() && !r.warnings.iter().any(|w| w.contains("not determined")), "connection {at}: {:?}", r.warnings);
        }
    }
    // The control: nothing older, nothing said.
    let mut acts = vec![hybrid; 6];
    acts.push(reply(&PROTOCOL_VERSION));
    let r = run("tls", server(acts));
    assert!(weak_versions(&r).is_empty() && r.warnings.is_empty() && r.gaps.is_empty(), "{:?}", r.warnings);
    assert!(!summary(&r).1.classical_offered);
}

/// A server with nothing but an old version, after STARTTLS too, where the
/// probe does not offer TLS 1.0 and 1.1 itself.
#[test]
fn a_server_with_only_an_old_version_is_reported() {
    for (version, name) in [(0x0300, "SSLv3"), (0x0301, "TLSv1.0")] {
        for (protocol, port) in
            [("tls", server(vec![server_hello(version, 0x002f)])), ("smtp-starttls", mail_server(vec![server_hello(version, 0x002f); 7]))]
        {
            let r = run(protocol, port);
            assert_eq!(weak_versions(&r), [name], "{protocol}: {:?}", r.warnings);
            assert_eq!(r.contacts[0].outcome, Outcome::Failed);
            assert!(r.gaps.iter().any(|g| g.kind == GapKind::Certificate), "{:?}", r.gaps);
        }
    }
}

/// The TLS 1.3 handshakes are answered with TLS 1.2 and the check for TLS 1.2
/// with a refusal, as by two members behind one address.
#[test]
fn tls_1_2_in_answer_to_tls_1_3_counts() {
    let hybrid = good(vec![X25519MLKEM768], &[&TLS13]);
    let old = server_hello_12(0xc02f);
    let mut acts = vec![hybrid.clone(), hybrid.clone(), old.clone(), old.clone(), old, hybrid];
    acts.push(reply(&PROTOCOL_VERSION));
    let r = run("tls", server(acts));
    let (f, p) = summary(&r);
    assert!(p.pq_offered && p.classical_offered, "{:?}", f.notes);
    assert!(has_note(f, "TLS 1.2 is accepted (ServerHello choosing TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)"), "{:?}", f.notes);
    assert!(weak_versions(&r).is_empty());
}

/// A version that does not exist is no refusal and no older version.
#[test]
fn a_nonsense_version_is_not_determined() {
    let hybrid = good(vec![X25519MLKEM768], &[&TLS13]);
    let mut acts = vec![hybrid.clone(), hybrid.clone(), server_hello(0x7a7a, 0x002f), hybrid.clone(), hybrid.clone(), hybrid];
    acts.push(reply(&PROTOCOL_VERSION));
    let r = run("tls", server(acts));
    assert!(summary(&r).1.classical_offered && weak_versions(&r).is_empty());
    assert!(r.warnings.iter().any(|w| w.contains("acceptance of X25519 not determined")), "{:?}", r.warnings);
}

// --- U6b-3: certificates that cannot be read ----------------------------------------------

/// A chain certificate with a broken date vanished without a word. With a
/// good one the same server is reported in full.
#[test]
fn a_certificate_that_cannot_be_read_is_reported() {
    let leaf = rcgen::generate_simple_self_signed(vec!["leaf.test".into()]).unwrap();
    let other = rcgen::generate_simple_self_signed(vec!["other.test".into()]).unwrap().cert.der().to_vec();
    // The first UTCTime or GeneralizedTime of the validity.
    let date = other.windows(2).position(|w| w == [0x17, 13] || w == [0x18, 15]).unwrap() + 2;
    let mut broken = other.clone();
    broken[date] = b'x';
    for (second, read) in [(other, true), (broken, false), (b"no certificate".to_vec(), false)] {
        let chain = vec![leaf.cert.der().clone(), CertificateDer::from(second)];
        let mut acts = vec![Act::Tls(config(vec![X25519MLKEM768, X25519], &[&TLS13], chain, &leaf.key_pair)); 6];
        acts.push(reply(&PROTOCOL_VERSION));
        let r = run("tls", server(acts));
        let certs = certificates(&r);
        assert_eq!(certs.len(), 2, "one finding for each certificate sent: {certs:#?}");
        let said = r.warnings.iter().any(|w| w.contains("certificate 1 of 2 presented by the server could not be read"));
        let counted = r.gaps.iter().any(|g| g.kind == GapKind::Certificate);
        assert_eq!((said, counted), (!read, !read), "{:?}", r.warnings);
        let status = certs[1].algorithm.as_ref().unwrap().status;
        assert_eq!(status == aegisq_core::QuantumStatus::Unknown, !read, "{:?}", certs[1]);
    }
}

// --- U6b-4: SSH 1 -----------------------------------------------------------------------

/// `SSH-1.99-` says that the server takes SSH 1, too (RFC 4253 section 5.1).
#[test]
fn a_banner_that_names_ssh_1_is_reported() {
    let ssh_1 = |r: &ProbeResult| {
        let of = |f: &Finding| matches!(&f.asset, AssetKind::Protocol(p) if p.protocol == "ssh" && p.weak_versions == ["SSHv1"]);
        r.findings.iter().filter(|f| of(f)).count()
    };
    let hybrid = kexinit("mlkem768x25519-sha256", "hmac-sha2-256");
    for (banner, found) in [("SSH-1.99-OpenSSH_3.9p1", 1), ("SSH-2.0-OpenSSH_9.9", 0)] {
        let r = run("ssh", talker([banner.as_bytes(), b"\r\n", &hybrid].concat(), vec![]));
        assert_eq!(ssh_1(&r), found, "{banner}: {:?}", r.findings);
        assert!(summary(&r).1.pq_offered && r.gaps.is_empty() && r.warnings.is_empty(), "{banner}: {:?}", r.warnings);
        let assessed = aegisq_policy::assess_all(r.findings.clone(), &aegisq_policy::Policy::default());
        let critical = assessed.iter().any(|a| a.assessment.priority == aegisq_policy::Priority::Critical);
        assert_eq!(critical, found == 1, "{banner}");
    }
    // Only SSH 1: its lists are not read, and the target is not "ok".
    let r = run("ssh", talker(b"SSH-1.5-1.2.27\r\n".to_vec(), vec![]));
    assert_eq!((ssh_1(&r), r.contacts[0].outcome, r.gaps.len()), (1, Outcome::Failed, 1), "{:?}", r.findings);
    // Something else entirely is not SSH 1.
    for banner in ["SSH-3.0-x\r\n", "SSH-1", "HTTP/1.1 400\r\n"] {
        let r = run("ssh", talker(banner.as_bytes().to_vec(), vec![]));
        assert!(r.findings.is_empty() && r.gaps.len() == 1, "{banner}: {:?}", r.findings);
    }
}

// --- U6b-5 and U6b-7 ------------------------------------------------------------------------

/// The large ClientHello is a possible cause only if a small one worked.
#[test]
fn the_size_of_the_client_hello_is_not_blamed_without_a_reason() {
    // Static RSA only: every handshake fails, with ML-KEM or without.
    let mut acts = vec![reply(&PROTOCOL_VERSION); 5];
    acts.extend([reply(&HANDSHAKE_FAILURE), server_hello_12(0x003c), reply(&PROTOCOL_VERSION)]);
    let r = run("tls", server(acts));
    let (f, _) = summary(&r);
    assert!(!has_note(f, "other handshakes succeeded") && !has_note(f, "large ClientHello"), "{:?}", f.notes);
    assert!(has_note(f, "no handshake was completed"), "{:?}", f.notes);

    let classical = good(vec![X25519], &[&TLS13]);
    let mut acts = vec![classical; 5];
    acts.extend([reply(&[]), reply(&PROTOCOL_VERSION)]);
    let r = run("tls", server(acts));
    assert!(has_note(summary(&r).0, "large ClientHello"), "the control: {:?}", summary(&r).0.notes);
}

/// U6-r2-4: "accepts X but not X25519MLKEM768", when that got no answer.
#[test]
fn a_group_without_an_answer_is_not_called_missing() {
    let both = good(vec![aws_lc_rs::kx_group::SECP256R1MLKEM768, X25519], &[&TLS13]);
    for (first, refused) in [(reply(&[]), false), (reply(&HANDSHAKE_FAILURE), true)] {
        let mut acts = vec![both.clone(); 6];
        acts[0] = first;
        acts.push(reply(&PROTOCOL_VERSION));
        let r = run("tls", server(acts));
        assert_eq!(has_note(summary(&r).0, "but not X25519MLKEM768"), refused, "{:?}", summary(&r).0.notes);
    }
}

/// U6-r2-6 and U6-r2-7: `handshake_failure` for every group alike, as from a
/// server whose certificate no offered signature algorithm fits, says nothing
/// about the groups; and what is open is said when nothing else worked, too.
#[test]
fn a_refusal_of_every_group_alike_is_not_about_the_group() {
    let mut acts = vec![reply(&HANDSHAKE_FAILURE); 6];
    acts.extend([reply(&[]), reply(&PROTOCOL_VERSION)]);
    let r = run("tls", server(acts));
    assert!(r.findings.is_empty());
    for open in ["acceptance of X25519MLKEM768, ", "acceptance of TLS 1.2 not determined"] {
        assert!(r.warnings.iter().any(|w| w.contains(open)), "{open}: {:?}", r.warnings);
    }
    assert_eq!(r.gaps.len(), 1, "one gap for a target that showed nothing: {:?}", r.gaps);

    // Where TLS 1.2 was chosen, TLS 1.3 is what was refused.
    let mut acts = vec![reply(&HANDSHAKE_FAILURE); 5];
    acts.extend([good(vec![X25519], &[&TLS12]), server_hello_12(0xc02f), reply(&PROTOCOL_VERSION)]);
    let r = run("tls", server(acts));
    assert!(r.warnings.is_empty() && r.gaps.is_empty(), "{:?}", r.warnings);
}

/// The same with a real server: TLS 1.3 with an Ed448 certificate.
#[test]
fn an_openssl_server_with_an_ed448_certificate_is_not_determined() {
    let dir = tempfile::tempdir().unwrap();
    let make =
        ["req", "-x509", "-newkey", "ed448", "-nodes", "-keyout", "key.pem", "-subj", "/CN=ed.test", "-days", "30", "-out", "cert.pem"];
    if !has_openssl(dir.path()) {
        return;
    }
    assert!(openssl(dir.path(), &make).unwrap().success());
    let s = start_s_server(dir.path(), &[]);
    let r = run("tls", s.port);
    assert!(r.warnings.iter().any(|w| w.contains("acceptance of X25519MLKEM768, ")), "{:?}", r.warnings);
    assert!(!r.gaps.is_empty());
}

/// U6-adv-4: TLS 1.0 and 1.1 are not tried after STARTTLS, so the report
/// cannot call a hybrid mail server done.
#[test]
fn untested_versions_after_starttls_count_as_classical() {
    let mut acts = vec![good(vec![X25519MLKEM768], &[&TLS13]); 6];
    // The second is for the certificate of the other kind of key.
    acts.extend([reply(&PROTOCOL_VERSION), reply(&HANDSHAKE_FAILURE)]);
    let r = run("smtp-starttls", mail_server(acts));
    let (f, p) = summary(&r);
    assert!(p.pq_offered && p.classical_offered, "{:?}", f.notes);
    assert!(has_note(f, "TLS 1.0 and 1.1 are not tested after STARTTLS"), "{:?}", f.notes);
    assert!(r.warnings.is_empty() && r.gaps.is_empty(), "{:?}", r.warnings);
}

/// U6-adv-5: one KEXINIT with thousands of names made a report of megabytes.
#[test]
fn a_flood_of_names_is_cut_and_said() {
    let many: Vec<String> = (1000..8500).map(|n| format!("rsa{n}")).collect();
    let flood = |hosts: &str| {
        let answer = [&b"SSH-2.0-x\r\n"[..], &kexinit_of("curve25519-sha256", hosts, "hmac-sha2-256")].concat();
        run("ssh", talker(answer, vec![]))
    };
    let r = flood(&many.join(","));
    assert!(r.findings.len() < 2 * aegisq_probe::MAX_SSH_NAMES, "{} findings", r.findings.len());
    assert_eq!(r.gaps.len(), 1, "{:?}", r.gaps);
    assert!(r.gaps[0].kind == GapKind::Names && r.gaps[0].detail.contains("7244 of the names"), "{:?}", r.gaps);
    assert!(r.findings.iter().any(|f| f.algorithm.as_ref().is_some_and(|a| a.name == "Algorithm names not read")));
    // The same name many times over is one name.
    let r = flood(&vec!["ssh-rsa"; 5000].join(","));
    assert!(r.gaps.is_empty() && r.findings.len() < 10, "{:?}", r.gaps);
}

/// U6-adv-8: a silent SSH server read "Resource temporarily unavailable (os
/// error 11)", and a MAC of `none` like any name that is not known.
#[test]
fn ssh_details_are_said_plainly() {
    let r = run_for("ssh", slow(&[], Duration::ZERO), Duration::from_millis(300));
    assert!(r.warnings[0].contains("did not finish within the probe timeout"), "{:?}", r.warnings);
    let r = run("ssh", talker(b"SSH-2.0-x\r\n\0\0".to_vec(), vec![]));
    assert!(r.warnings[0].contains("closed the connection"), "{:?}", r.warnings);
    let r = run("ssh", talker([&b"SSH-2.0-x\r\n"[..], &kexinit("curve25519-sha256", "hmac-sha2-256,none")].concat(), vec![]));
    let none = r.findings.iter().find(|f| f.evidence == "MACs none").unwrap();
    assert_eq!(none.algorithm.as_ref().unwrap().status, aegisq_core::QuantumStatus::ClassicallyBroken);
}

// --- V10: certificates of every handshake, and what counts as an answer ------------------

/// A certificate for `name`, signed by itself, and its key.
fn self_signed(name: &str) -> (CertificateDer<'static>, rcgen::KeyPair) {
    let ck = rcgen::generate_simple_self_signed(vec![name.into()]).unwrap();
    (ck.cert.der().clone(), ck.key_pair)
}

const BOTH: [&dyn SupportedKxGroup; 2] = [X25519MLKEM768, X25519];

/// V10-1: the report had the chain of the PQ-capable client only, and called
/// itself complete. Each of the six handshakes is the odd one here in turn.
#[test]
fn a_certificate_of_any_handshake_is_reported() {
    let groups = || tls::probe_groups();
    let (usual, key) = self_signed("usual.test");
    let (odd, odd_key) = self_signed("odd.test");
    let act = |c: &CertificateDer<'static>, k: &rcgen::KeyPair| Act::Tls(config(groups(), &[&TLS13], vec![c.clone()], k));
    for at in 0..6 {
        // With its own key, and with one that is not: that handshake fails.
        for proven in [true, false] {
            let mut acts = vec![act(&usual, &key); 6];
            acts[at] = act(&odd, if proven { &odd_key } else { &key });
            acts.push(reply(&PROTOCOL_VERSION));
            let r = run("tls", server(acts));
            let certs = certificates(&r);
            let named = |name: &str| certs.iter().filter(|f| asset_text(&f.asset).contains(name) || has_note(f, name)).count();
            assert_eq!(certs.len(), 2, "handshake {at}: {certs:#?}");
            let unproven: Vec<bool> = certs.iter().map(|f| has_note(f, "nothing shows that the server holds its private key")).collect();
            assert_eq!(unproven.iter().filter(|u| **u).count(), usize::from(!proven), "handshake {at}: {unproven:?} {}", named("odd"));
            assert!(certs[0].evidence.ends_with("in chain 1 of 2") && certs[1].evidence.ends_with("in chain 2 of 2"), "{certs:#?}");
            assert!(has_note(summary(&r).0, "2 different certificate chains"), "{:?}", summary(&r).0.notes);
        }
    }
    // The control: one chain, however often.
    let mut acts = vec![act(&usual, &key); 6];
    acts.push(reply(&PROTOCOL_VERSION));
    let r = run("tls", server(acts));
    assert_eq!(certificates(&r).len(), 1);
    assert_eq!(certificates(&r)[0].evidence, "certificate 0 of 1 presented by the server");
    assert!(!has_note(summary(&r).0, "different certificate chains"), "{:?}", summary(&r).0.notes);
}

/// The same chain in a failed and in a completed handshake is one chain, and
/// it is proven; a certificate that two chains share is reported once.
#[test]
fn chains_are_told_apart_by_what_is_in_them() {
    let (leaf, key) = self_signed("leaf.test");
    let (other, other_key) = self_signed("other.test");
    let (ca, _) = self_signed("ca.test");
    let act =
        |c: &CertificateDer<'static>, k: &rcgen::KeyPair| Act::Tls(config(tls::probe_groups(), &[&TLS13], vec![c.clone(), ca.clone()], k));
    // Wrong key first, then right.
    let mut acts = vec![act(&leaf, &other_key), act(&leaf, &key), act(&other, &other_key)];
    acts.extend(vec![act(&leaf, &key); 3]);
    acts.push(reply(&PROTOCOL_VERSION));
    let r = run("tls", server(acts));
    let certs = certificates(&r);
    assert_eq!(certs.len(), 3, "two leaves and one CA: {certs:#?}");
    assert!(certs.iter().all(|f| !has_note(f, "nothing shows")), "{certs:#?}");
}

/// V10-2: a chain of thousands made a report of 14 MB.
#[test]
fn a_flood_of_certificates_is_cut_and_said() {
    let (leaf, key) = self_signed("leaf.test");
    let limit = aegisq_probe::MAX_CHAIN_CERTIFICATES;
    for more in [0, 1, 3000] {
        let mut chain = vec![leaf.clone()];
        chain.extend((1..limit + more).map(|n| CertificateDer::from((n as u32).to_be_bytes().to_vec())));
        let mut acts = vec![Act::Tls(config(BOTH.to_vec(), &[&TLS13], chain, &key)); 6];
        acts.push(reply(&PROTOCOL_VERSION));
        let r = run("tls", server(acts));
        assert_eq!(certificates(&r).len(), limit + usize::from(more > 0), "{more}");
        let cut: Vec<_> = r.gaps.iter().filter(|g| g.detail.contains(&format!("{more} of the {} certificates", limit + more))).collect();
        assert_eq!(cut.len(), usize::from(more > 0), "{more}: {:?}", r.gaps);
        assert_eq!(r.gaps.len(), limit - 1 + cut.len(), "{more}");
    }
}

/// A TLS 1.2 server that takes only clients with a certificate.
fn wants_client_certificate(chain: CertificateDer<'static>, key: &rcgen::KeyPair) -> Arc<ServerConfig> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(chain.clone()).unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build().unwrap();
    let signed_by = provider.key_provider.load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()))).unwrap();
    #[derive(Debug)]
    struct Fixed(Arc<CertifiedKey>);
    impl ResolvesServerCert for Fixed {
        fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            Some(self.0.clone())
        }
    }
    Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS12])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_cert_resolver(Arc::new(Fixed(Arc::new(CertifiedKey::new(vec![chain], signed_by))))),
    )
}

/// V10-3: every failure after a TLS 1.2 certificate counted as an answer, so
/// a probe without one completed handshake was complete.
#[test]
fn only_a_demand_for_a_client_certificate_is_an_answer() {
    let (cert, key) = self_signed("tls12.test");
    let (_, other_key) = self_signed("other.test");
    let mtls = wants_client_certificate(cert.clone(), &key);
    let plain = config(vec![X25519], &[&TLS12], vec![cert.clone()], &key);
    let cases = [
        ("asks for a certificate", Act::Tls(mtls.clone()), true),
        ("signs with another key", Act::Tls(config(vec![X25519], &[&TLS12], vec![cert.clone()], &other_key)), false),
        ("asks, and signs with another key", Act::Tls(wants_client_certificate(cert.clone(), &other_key)), false),
        ("closes", Act::FirstFlight(plain.clone(), true), false),
        ("is silent", Act::FirstFlight(plain, false), false),
        ("asks, and closes", Act::FirstFlight(mtls.clone(), true), false),
        ("asks, and is silent", Act::FirstFlight(mtls, false), false),
    ];
    for (what, act, answer) in cases {
        let mut acts = vec![reply(&PROTOCOL_VERSION); 5];
        acts.extend([act, server_hello_12(0xc02b), reply(&PROTOCOL_VERSION)]);
        let r = run_for("tls", server(acts), Duration::from_secs(1));
        assert_eq!(r.stats.tls_handshakes, 0, "{what}");
        assert!(!certificates(&r).is_empty(), "{what}: the certificate is reported");
        let open = r.gaps.iter().filter(|g| g.kind == GapKind::Check).count();
        assert_eq!(open, usize::from(!answer), "{what}: {:?}", r.gaps);
    }
}

/// V10-4: P-521, X448 and the ffdhe groups are not tested, so a server that
/// refuses the three classical groups of the probe is not done.
#[test]
fn groups_that_are_not_tested_are_named_in_the_advice() {
    let hybrid = good(vec![X25519MLKEM768], &[&TLS13]);
    let mut acts = vec![hybrid.clone()];
    acts.extend(vec![reply(&HANDSHAKE_FAILURE); 4]);
    acts.extend([hybrid, reply(&PROTOCOL_VERSION)]);
    let r = run("tls", server(acts));
    assert!(!summary(&r).1.classical_offered);
    let assessed = aegisq_policy::assess_all(r.findings.clone(), &aegisq_policy::Policy::default());
    let live = assessed.iter().find(|a| a.finding.detector == "probe.tls").unwrap();
    let advice = &live.assessment.recommendation;
    assert!(!advice.contains("No action") && ["P-521", "X448", "ffdhe"].iter().all(|g| advice.contains(g)), "{advice}");
}
