//! TLS 1.0/1.1 acceptance detection (`aegisq_probe::legacy`).
//!
//! The positive cases run the system `openssl s_server` (OpenSSL 3.0, which
//! can still be told to speak TLS 1.0 and 1.1) on 127.0.0.1; they are skipped
//! when `openssl` is not installed, unless `AEGISQ_REQUIRE_INTEROP=1` (CI sets
//! it), which turns a missing `openssl` into a failure. A rustls server is the
//! "not accepted" control, and scripted responders cover alerts, truncation,
//! oversized records and garbage.

use aegisq_core::{AssetKind, Finding, QuantumStatus};
use aegisq_probe::allow::AllowList;
use aegisq_probe::legacy::{self, Verdict, Version};
use aegisq_probe::{probe, ProbeOptions, ProbeResult};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(5);

fn connector(addr: SocketAddr) -> impl FnMut() -> std::io::Result<TcpStream> {
    move || {
        let s = TcpStream::connect_timeout(&addr, TIMEOUT)?;
        s.set_read_timeout(Some(TIMEOUT))?;
        s.set_write_timeout(Some(TIMEOUT))?;
        Ok(s)
    }
}

fn run(port: u16) -> ProbeResult {
    let list = AllowList::from_toml(&format!("[[target]]\nhost = \"127.0.0.1\"\nport = {port}\nprotocol = \"tls\"\n")).unwrap();
    probe(&list.select(&[]).unwrap(), &ProbeOptions { timeout: TIMEOUT, ..Default::default() })
}

fn legacy_finding(r: &ProbeResult) -> Option<&Finding> {
    r.findings.iter().find(|f| f.detector == "probe.tls.version")
}

fn weak_versions(f: &Finding) -> &[String] {
    match &f.asset {
        AssetKind::Protocol(p) => &p.weak_versions,
        other => panic!("not a protocol finding: {other:?}"),
    }
}

// --- openssl s_server (positive cases) -------------------------------------

/// A running `openssl s_server`, killed on drop.
struct SServer {
    child: Child,
    port: u16,
    _dir: tempfile::TempDir,
}

impl Drop for SServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Start `OPENSSL_CONF=/dev/null openssl s_server <version_flag> -cipher
/// 'DEFAULT:@SECLEVEL=0'` with a throwaway self-signed ECDSA certificate, or
/// `None` when openssl is not installed (a failure under
/// `AEGISQ_REQUIRE_INTEROP=1`).
fn s_server(version_flag: &str) -> Option<SServer> {
    let required = std::env::var("AEGISQ_REQUIRE_INTEROP").is_ok_and(|v| v == "1");
    if Command::new("openssl").arg("version").stdout(Stdio::null()).stderr(Stdio::null()).status().is_err() {
        assert!(!required, "AEGISQ_REQUIRE_INTEROP=1 but `openssl` is not installed");
        eprintln!("skipping: openssl is not installed");
        return None;
    }
    // A test-only certificate and key for the local s_server; never read by the probe.
    let dir = tempfile::tempdir().unwrap();
    let ck = rcgen::generate_simple_self_signed(vec!["legacy.test".into()]).unwrap();
    std::fs::write(dir.path().join("cert.pem"), ck.cert.pem()).unwrap();
    std::fs::write(dir.path().join("key.pem"), ck.key_pair.serialize_pem()).unwrap();
    let mut child = Command::new("openssl")
        .env("OPENSSL_CONF", "/dev/null")
        .args(["s_server", version_flag, "-cipher", "DEFAULT:@SECLEVEL=0", "-accept", "127.0.0.1:0", "-cert"])
        .arg(dir.path().join("cert.pem"))
        .arg("-key")
        .arg(dir.path().join("key.pem"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("start openssl s_server");
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut port = None;
    for _ in 0..16 {
        let mut line = String::new();
        if out.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        if let Some(addr) = line.trim().strip_prefix("ACCEPT ") {
            port = addr.rsplit(':').next().and_then(|p| p.parse::<u16>().ok());
            break;
        }
    }
    // Keep draining s_server's output so it never blocks on a full pipe.
    std::thread::spawn(move || std::io::copy(&mut out, &mut std::io::sink()));
    let port = port.expect("openssl s_server printed its listening address");
    Some(SServer { child, port, _dir: dir })
}

#[test]
fn openssl_tls1_server_is_detected_as_accepting_tls_1_0() {
    let Some(server) = s_server("-tls1") else { return };
    let addr = SocketAddr::from(([127, 0, 0, 1], server.port));
    let obs = legacy::probe("legacy.test", &mut connector(addr));
    assert!(matches!(obs.verdict(Version::Tls10), Some(Verdict::Accepted { .. })), "{obs:?}");
    // Offered TLS 1.1, the server answers with TLS 1.0: TLS 1.1 is not accepted.
    assert!(matches!(obs.verdict(Version::Tls11), Some(Verdict::NotAccepted(why)) if why.contains("TLS 1.0")), "{obs:?}");

    // End to end: the probe reports it, classically broken.
    let r = run(server.port);
    let f = legacy_finding(&r).unwrap_or_else(|| panic!("no probe.tls.version finding: {:?} {:?}", r.findings, r.warnings));
    assert_eq!(weak_versions(f), ["TLSv1.0"]);
    assert_eq!(aegisq_policy::risk::effective_status(f), QuantumStatus::ClassicallyBroken);
    assert!(f.evidence.contains("TLS 1.0 ServerHello"), "{}", f.evidence);
    assert_eq!(f.address.as_deref(), Some("127.0.0.1"));
}

#[test]
fn openssl_tls1_1_server_is_detected_as_accepting_tls_1_1() {
    let Some(server) = s_server("-tls1_1") else { return };
    let addr = SocketAddr::from(([127, 0, 0, 1], server.port));
    let obs = legacy::probe("legacy.test", &mut connector(addr));
    assert!(matches!(obs.verdict(Version::Tls11), Some(Verdict::Accepted { .. })), "{obs:?}");
    assert!(matches!(obs.verdict(Version::Tls10), Some(Verdict::NotAccepted(_))), "{obs:?}");

    let r = run(server.port);
    let f = legacy_finding(&r).unwrap_or_else(|| panic!("no probe.tls.version finding: {:?} {:?}", r.findings, r.warnings));
    assert_eq!(weak_versions(f), ["TLSv1.1"]);
    assert_eq!(aegisq_policy::risk::effective_status(f), QuantumStatus::ClassicallyBroken);
}

// --- rustls (negative control) ---------------------------------------------

/// A rustls server (TLS 1.2 and 1.3) that accepts any number of connections.
fn rustls_server() -> u16 {
    let ck = rcgen::generate_simple_self_signed(vec!["legacy.test".into()]).unwrap();
    let cert = CertificateDer::from(ck.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der()));
    let cfg = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for sock in listener.incoming() {
            let Ok(mut sock) = sock else { continue };
            let cfg = cfg.clone();
            std::thread::spawn(move || {
                sock.set_read_timeout(Some(TIMEOUT)).ok();
                let mut conn = ServerConnection::new(cfg).unwrap();
                while conn.is_handshaking() {
                    if conn.complete_io(&mut sock).is_err() {
                        let _ = conn.write_tls(&mut sock);
                        return;
                    }
                }
                let mut buf = [0u8; 64];
                while let Ok((r, _)) = conn.complete_io(&mut sock) {
                    if r == 0 || matches!(conn.reader().read(&mut buf), Ok(0)) {
                        return;
                    }
                }
            });
        }
    });
    port
}

#[test]
fn rustls_server_does_not_accept_tls_1_0_or_1_1() {
    let port = rustls_server();
    let obs = legacy::probe("legacy.test", &mut connector(SocketAddr::from(([127, 0, 0, 1], port))));
    for v in [Version::Tls10, Version::Tls11] {
        assert!(matches!(obs.verdict(v), Some(Verdict::NotAccepted(why)) if why.contains("protocol_version")), "{v:?}: {obs:?}");
    }
    let r = run(port);
    assert!(legacy_finding(&r).is_none(), "{:?}", r.findings);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    let summary = r.findings.iter().find(|f| f.detector == "probe.tls").expect("summary");
    assert!(!summary.notes.iter().any(|n| n.contains("TLS 1.0/1.1")), "{:?}", summary.notes);
    assert!(summary.notes.iter().any(|n| n.contains("TLS 1.0 and TLS 1.1 are not accepted")), "{:?}", summary.notes);
}

// --- scripted responders ----------------------------------------------------

/// Serve one connection per entry of `replies`: read the ClientHello record,
/// send the reply, close. Returns the port and what each client sent.
fn scripted(replies: Vec<Vec<u8>>) -> (u16, std::thread::JoinHandle<Vec<Vec<u8>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let h = std::thread::spawn(move || {
        let mut got = Vec::new();
        listener.set_nonblocking(true).unwrap();
        for reply in replies {
            // Give up after a while, so a probe that never connects fails the test instead of hanging it.
            let deadline = std::time::Instant::now() + 2 * TIMEOUT;
            let mut s = loop {
                match listener.accept() {
                    Ok((s, _)) => break s,
                    Err(_) if std::time::Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
                    Err(e) => panic!("the probe never connected: {e}"),
                }
            };
            s.set_nonblocking(false).unwrap();
            s.set_read_timeout(Some(TIMEOUT)).unwrap();
            let mut header = [0u8; 5];
            s.read_exact(&mut header).unwrap();
            let mut body = vec![0u8; u16::from_be_bytes([header[3], header[4]]) as usize];
            s.read_exact(&mut body).unwrap();
            let mut sent = header.to_vec();
            sent.extend(body);
            got.push(sent);
            let _ = s.write_all(&reply);
            let _ = s.shutdown(std::net::Shutdown::Write);
            // Wait for the probe to close its side.
            let _ = s.read_to_end(&mut Vec::new());
        }
        got
    });
    (port, h)
}

fn one(reply: Vec<u8>, v: Version) -> Verdict {
    let (port, h) = scripted(vec![reply]);
    let verdict = legacy::probe_version(v, "legacy.test", &mut connector(SocketAddr::from(([127, 0, 0, 1], port))));
    h.join().unwrap();
    verdict
}

fn unknown(v: &Verdict) -> &str {
    match v {
        Verdict::Unknown(why) => why,
        other => panic!("expected unknown, got {other:?}"),
    }
}

/// A ServerHello record: version, cipher suite, with a 32-byte session ID.
fn server_hello(version: u16, suite: u16) -> Vec<u8> {
    let mut body = version.to_be_bytes().to_vec();
    body.extend([7u8; 32]);
    body.push(32);
    body.extend([9u8; 32]);
    body.extend(suite.to_be_bytes());
    body.push(0);
    let mut hs = vec![2, 0, 0, body.len() as u8];
    hs.extend(body);
    let mut rec = vec![22, 3, (version & 0xff) as u8, 0, hs.len() as u8];
    rec.extend(hs);
    rec
}

#[test]
fn a_scripted_server_hello_is_accepted() {
    match one(server_hello(0x0301, 0xc013), Version::Tls10) {
        Verdict::Accepted { cipher } => assert_eq!(cipher, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"),
        other => panic!("{other:?}"),
    }
    match one(server_hello(0x0302, 0x002f), Version::Tls11) {
        Verdict::Accepted { cipher } => assert_eq!(cipher, "TLS_RSA_WITH_AES_128_CBC_SHA"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn alerts_are_unknown_with_a_reason_except_protocol_version() {
    let why = one(vec![21, 3, 1, 0, 2, 2, 40], Version::Tls10);
    assert!(unknown(&why).contains("handshake_failure (40)"), "{why:?}");
    let why = one(vec![21, 3, 1, 0, 2, 2, 80], Version::Tls11);
    assert!(unknown(&why).contains("internal_error (80)"), "{why:?}");
    assert!(matches!(one(vec![21, 3, 1, 0, 2, 2, 70], Version::Tls10), Verdict::NotAccepted(w) if w.contains("protocol_version")));
}

#[test]
fn truncation_is_unknown_with_a_reason() {
    let why = one(vec![], Version::Tls10);
    assert!(unknown(&why).contains("closed the connection without replying"), "{why:?}");
    let why = one(vec![22, 3, 1], Version::Tls10);
    assert!(unknown(&why).contains("truncated record header"), "{why:?}");
    let mut short = server_hello(0x0301, 0xc013);
    short.truncate(20);
    let why = one(short, Version::Tls10);
    assert!(unknown(&why).contains("truncated record"), "{why:?}");
    // A complete record that ends inside the ServerHello.
    let why = one(vec![22, 3, 1, 0, 6, 2, 0, 0, 2, 3, 1], Version::Tls10);
    assert!(unknown(&why).contains("truncated ServerHello"), "{why:?}");
}

#[test]
fn oversized_records_are_unknown_and_not_read() {
    // Announces 16 KiB + 1 bytes and sends 20 KiB.
    let mut reply = vec![22, 3, 1, 0x40, 0x01];
    reply.extend(vec![0u8; 20 * 1024]);
    let why = one(reply, Version::Tls10);
    assert!(unknown(&why).contains("exceeds the 16 KiB limit"), "{why:?}");
}

#[test]
fn garbage_and_protocol_violations_are_unknown() {
    let why = one(b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec(), Version::Tls10);
    assert!(unknown(&why).contains("not a TLS handshake or alert record"), "{why:?}");
    // A server choosing a version above the one offered.
    let why = one(server_hello(0x0303, 0xc013), Version::Tls10);
    assert!(unknown(&why).contains("TLS 1.2"), "{why:?}");
    // A cipher suite the probe never offered.
    let why = one(server_hello(0x0301, 0x1301), Version::Tls10);
    assert!(unknown(&why).contains("0x1301"), "{why:?}");
    // Not a ServerHello.
    let why = one(vec![22, 3, 1, 0, 4, 14, 0, 0, 0], Version::Tls10);
    assert!(unknown(&why).contains("not a ServerHello"), "{why:?}");
}

/// The probe sends exactly the documented ClientHello, one per version, and
/// nothing else.
#[test]
fn the_client_hello_bytes_are_exactly_the_documented_ones() {
    let (port, h) = scripted(vec![vec![21, 3, 1, 0, 2, 2, 70], vec![21, 3, 1, 0, 2, 2, 70]]);
    let obs = legacy::probe("legacy.test", &mut connector(SocketAddr::from(([127, 0, 0, 1], port))));
    assert!(obs.results.iter().all(|(_, v)| matches!(v, Verdict::NotAccepted(_))), "{obs:?}");
    let sent = h.join().unwrap();
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let expected = |version: &str| {
        [
            "16 0301 0079",                                                        // handshake record, TLS 1.0 record version, 121 bytes
            "01 000075",                                                           // ClientHello, 117 bytes
            version,                                                               // client_version
            "61656769737120 70726f62653a20 544c5320312e302f312e3120 636865636b21", // random: "aegisq probe: TLS 1.0/1.1 check!"
            "00",                                                                  // no session ID
            "0016 c00a c009 c014 c013 0039 0033 0035 002f c012 000a 00ff",         // 11 cipher suites
            "01 00",                                                               // null compression only
            "0036",                                                                // 54 bytes of extensions
            "0000 0010 000e 00 000b 6c65676163792e74657374",                       // server_name "legacy.test"
            "000a 0008 0006 001d 0017 0018",                                       // supported_groups x25519, P-256, P-384
            "000b 0002 01 00",                                                     // ec_point_formats uncompressed
            "000d 000c 000a 0403 0804 0401 0203 0201",                             // signature_algorithms
        ]
        .concat()
        .replace(' ', "")
    };
    assert_eq!(sent.len(), 2);
    assert_eq!(hex(&sent[0]), expected("0301"));
    assert_eq!(hex(&sent[1]), expected("0302"));
    assert_eq!(hex(&legacy::client_hello(Version::Tls10, "legacy.test")), expected("0301"));
}

/// No SNI for an IP-address target (RFC 6066 §3).
#[test]
fn an_ip_address_target_gets_no_server_name() {
    let hello = legacy::client_hello(Version::Tls11, "127.0.0.1");
    assert!(!hello.windows(9).any(|w| w == b"127.0.0.1"));
    assert_eq!(u16::from_be_bytes([hello[3], hello[4]]) as usize, hello.len() - 5);
}

#[test]
fn a_closed_port_is_unknown_not_a_panic() {
    // Port 0 accepts no connection on any host. A port taken from a dropped
    // listener could be bound again by a test running in parallel before
    // the probe connects, which made this test fail on the self-hosted
    // runner on 2026-12-14 ("could not send the ClientHello: Broken pipe").
    let v = legacy::probe_version(Version::Tls10, "legacy.test", &mut connector(SocketAddr::from(([127, 0, 0, 1], 0))));
    assert!(unknown(&v).contains("could not connect"), "{v:?}");
}
