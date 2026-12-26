//! A server with one certificate for RSA and one for ECDSA (AI review of
//! 2026-12-25, U68A-1 and PB-3): each is reported, whichever the server
//! prefers and whichever version it speaks, and one that could not be read is
//! a gap. All servers listen on 127.0.0.1; keys are made up for each run.

use aegisq_core::{AssetKind, Finding};
use aegisq_probe::allow::AllowList;
use aegisq_probe::{probe, GapKind, Outcome, ProbeOptions, ProbeResult};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

fn run(protocol: &str, port: u16) -> ProbeResult {
    let text = format!("[[target]]\nhost = \"127.0.0.1\"\nport = {port}\nprotocol = \"{protocol}\"\n");
    probe(
        &AllowList::from_toml(&text).unwrap().select(&[]).unwrap(),
        &ProbeOptions { timeout: Duration::from_secs(5), ..Default::default() },
    )
}

fn certificates(r: &ProbeResult) -> Vec<&Finding> {
    r.findings.iter().filter(|f| f.detector == "probe.tls.certificate").collect()
}

/// The keys of the certificates reported, sorted.
fn keys(r: &ProbeResult) -> Vec<String> {
    let key = |f: &&Finding| match &f.asset {
        AssetKind::Certificate(c) => c.public_key_algorithm.as_ref().map(|a| a.name.clone()),
        _ => None,
    };
    let mut out: Vec<String> = certificates(r).iter().filter_map(key).collect();
    out.sort();
    out.dedup();
    out
}

fn certificate_gaps(r: &ProbeResult) -> Vec<&str> {
    r.gaps.iter().filter(|g| g.kind == GapKind::Certificate).map(|g| g.detail.as_str()).collect()
}

// --- openssl s_server ------------------------------------------------------------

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

fn openssl(dir: &Path, args: &[&str]) -> bool {
    let mut c = Command::new("openssl");
    c.env("OPENSSL_CONF", "/dev/null").current_dir(dir).args(args);
    c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    c.status().is_ok_and(|s| s.success())
}

/// `rsa.pem` (1024 bits, SHA-1) and `ec.pem` (P-256) with their keys, or
/// `None` without openssl.
fn two_certificates(dir: &Path) -> Option<()> {
    if !openssl(dir, &["version"]) {
        assert!(!std::env::var("AEGISQ_REQUIRE_INTEROP").is_ok_and(|v| v == "1"), "`openssl` is not installed");
        eprintln!("skipping: openssl is not installed");
        return None;
    }
    assert!(openssl(dir, &["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:1024", "-out", "rsa.key"]));
    assert!(openssl(dir, &["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", "ec.key"]));
    assert!(openssl(dir, &["req", "-x509", "-sha1", "-key", "rsa.key", "-subj", "/CN=rsa.test", "-days", "30", "-out", "rsa.pem"]));
    assert!(openssl(dir, &["req", "-x509", "-key", "ec.key", "-subj", "/CN=ec.test", "-days", "30", "-out", "ec.pem"]));
    Some(())
}

fn s_server(dir: &Path, args: &[&str]) -> SServer {
    let mut child = Command::new("openssl")
        .env("OPENSSL_CONF", "/dev/null")
        .current_dir(dir)
        .args(["s_server", "-accept", "127.0.0.1:0"])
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
    SServer { child, port: line.trim().rsplit(':').next().unwrap().parse().unwrap() }
}

const RSA: [&str; 4] = ["-cert", "rsa.pem", "-key", "rsa.key"];
const EC: [&str; 4] = ["-cert", "ec.pem", "-key", "ec.key"];
const SECOND_EC: [&str; 4] = ["-dcert", "ec.pem", "-dkey", "ec.key"];
const SECOND_RSA: [&str; 4] = ["-dcert", "rsa.pem", "-dkey", "rsa.key"];

#[test]
fn both_certificates_of_a_server_are_reported() {
    let dir = tempfile::tempdir().unwrap();
    let Some(()) = two_certificates(dir.path()) else { return };
    let any = "DEFAULT@SECLEVEL=0";
    // The order of the review: the server prefers its RSA suites.
    let rsa_first = "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:\
                     ECDHE-ECDSA-AES256-GCM-SHA384:@SECLEVEL=0";
    let cases: [(&[&str], &[&str], &[&str]); 7] = [
        (&RSA, &SECOND_EC, &["-serverpref", "-no_tls1", "-no_tls1_1", "-cipher", rsa_first]),
        (&EC, &SECOND_RSA, &["-cipher", any]),
        (&EC, &SECOND_RSA, &["-serverpref", "-cipher", any]),
        (&EC, &SECOND_RSA, &["-tls1_2", "-cipher", any]),
        (&RSA, &SECOND_EC, &["-tls1_2", "-serverpref", "-cipher", rsa_first]),
        // Only in TLS 1.3, where no certificate is in the clear.
        (&EC, &SECOND_RSA, &["-tls1_3", "-cipher", any]),
        // TLS 1.2 has no suite for the RSA key, and TLS 1.3 needs none.
        (&EC, &SECOND_RSA, &["-cipher", "ECDHE-ECDSA-AES128-GCM-SHA256:@SECLEVEL=0"]),
    ];
    for (first, second, more) in cases {
        let s = s_server(dir.path(), &[first, second, more].concat());
        let r = run("tls", s.port);
        assert_eq!(keys(&r), ["ECDSA-P256", "RSA-1024"], "{more:?}: {:?}", r.warnings);
        assert!(certificate_gaps(&r).is_empty(), "{more:?}: {:?}", r.gaps);
        // rustls does not take a key this short, so nothing was proven for it.
        for f in certificates(&r).iter().filter(|f| f.evidence.contains("chain 2")) {
            assert!(f.notes.iter().any(|n| n.contains("nothing shows that the server holds its private key")), "{:?}", f.notes);
        }
    }
}

/// U6A-1: a server that takes only TLS 1.0 or 1.1 is asked in these.
#[test]
fn both_certificates_of_an_old_server_are_reported() {
    let dir = tempfile::tempdir().unwrap();
    let Some(()) = two_certificates(dir.path()) else { return };
    let any = ["-cipher", "ALL:@SECLEVEL=0"];
    let both_old = ["-no_tls1_2", "-no_tls1_3"];
    for version in [&["-tls1"][..], &["-tls1_1"], &both_old] {
        for (first, second) in [(&EC, &SECOND_RSA), (&RSA, &SECOND_EC)] {
            let s = s_server(dir.path(), &[&first[..], second, version, &any].concat());
            let r = run("tls", s.port);
            assert_eq!(keys(&r), ["ECDSA-P256", "RSA-1024"], "{version:?} {first:?}: {:?}", r.gaps);
            assert!(certificate_gaps(&r).is_empty(), "{version:?} {first:?}: {:?}", r.gaps);
        }
        for (only, key) in [(&EC, "ECDSA-P256"), (&RSA, "RSA-1024")] {
            let s = s_server(dir.path(), &[&only[..], version, &any].concat());
            let r = run("tls", s.port);
            assert_eq!(keys(&r), [key], "{version:?}");
            assert!(certificate_gaps(&r).is_empty(), "{key} {version:?}: {:?}", r.gaps);
        }
    }
}

/// One certificate is no gap, whichever kind it is.
#[test]
fn a_server_with_one_certificate_has_no_other() {
    let dir = tempfile::tempdir().unwrap();
    let Some(()) = two_certificates(dir.path()) else { return };
    for (only, key) in [(EC, "ECDSA-P256"), (RSA, "RSA-1024")] {
        for version in [&[][..], &["-tls1_2"], &["-tls1_3"]] {
            let s = s_server(dir.path(), &[&only[..], version, &["-cipher", "DEFAULT@SECLEVEL=0"]].concat());
            let r = run("tls", s.port);
            assert_eq!(keys(&r), [key], "{version:?}");
            assert!(certificate_gaps(&r).is_empty(), "{key} {version:?}: {:?}", r.gaps);
        }
    }
}

// --- Servers of fixed bytes ----------------------------------------------------------

fn handshake_record(body: &[u8]) -> Vec<u8> {
    [&[22, 3, 3][..], &(body.len() as u16).to_be_bytes(), body].concat()
}

fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    [&[kind][..], &(body.len() as u32).to_be_bytes()[1..], body].concat()
}

fn server_hello(suite: u16) -> Vec<u8> {
    message(2, &[&[3, 3][..], &[7; 32], &[0], &suite.to_be_bytes(), &[0]].concat())
}

fn certificate(ders: &[&[u8]]) -> Vec<u8> {
    let entry = |d: &&[u8]| [&(d.len() as u32).to_be_bytes()[1..], *d].concat();
    let list: Vec<u8> = ders.iter().flat_map(entry).collect();
    message(11, &[&(list.len() as u32).to_be_bytes()[1..], &list].concat())
}

/// A server that answers a TLS 1.2 ClientHello with `first`, a second one of
/// that kind with `second`, and everything else with a protocol_version alert.
fn server(first: Vec<u8>, second: Vec<u8>) -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let asked = Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            let mut hello = vec![0u8; 4096];
            let n = s.read(&mut hello).unwrap_or(0);
            let ours = hello[..n].windows(32).any(|w| w == b"aegisq probe: TLS 1.2 check only");
            let answer = match ours.then(|| count.fetch_add(1, Ordering::SeqCst)) {
                Some(0) => &first,
                Some(_) => &second,
                None => &vec![21, 3, 3, 0, 2, 2, 70],
            };
            let _ = s.write_all(answer);
            close(s);
        }
    });
    (port, asked)
}

fn close(mut s: TcpStream) {
    let _ = s.shutdown(std::net::Shutdown::Write);
    s.set_read_timeout(Some(Duration::from_secs(2))).ok();
    let _ = std::io::copy(&mut s, &mut std::io::sink());
}

const NOTHING_FITS: [u8; 7] = [21, 3, 3, 0, 2, 2, 40];
/// TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 and its RSA twin.
const EC_SUITE: u16 = 0xc02c;
const RSA_SUITE: u16 = 0xc030;

fn self_signed(name: &str) -> Vec<u8> {
    rcgen::generate_simple_self_signed(vec![name.into()]).unwrap().cert.der().to_vec()
}

/// However the messages are cut into records, the certificate is read, and
/// never more than the bound.
#[test]
fn a_certificate_is_read_across_records() {
    let der = self_signed("cut.test");
    let filler = vec![0x30u8; 9000];
    let flight = [server_hello(EC_SUITE), certificate(&[&der, &filler])].concat();
    // The ServerHello stands in the first record, as every version of the
    // probe needs it to.
    let hello = server_hello(EC_SUITE).len();
    for cut in [1, 7, 500, 16000] {
        let mut wire = handshake_record(&flight[..hello + 3]);
        flight[hello + 3..].chunks(cut).for_each(|c| wire.extend(handshake_record(c)));
        let (port, asked) = server(wire, NOTHING_FITS.to_vec());
        let r = run("tls", port);
        assert_eq!(r.contacts[0].outcome, Outcome::Failed, "no handshake was completed");
        assert_eq!(keys(&r), ["ECDSA-P256"], "{cut}: {:?}", r.gaps);
        assert!(certificates(&r)[0].notes.iter().any(|n| n.contains("nothing shows that the server holds its private key")));
        assert_eq!(asked.load(Ordering::SeqCst), 2, "once more, for the RSA key");
    }
}

/// A certificate that is not there or cannot be read is a gap.
#[test]
fn a_certificate_that_is_not_read_is_a_gap() {
    let der = self_signed("gap.test");
    let hello = server_hello(EC_SUITE);
    let good = handshake_record(&[hello.clone(), certificate(&[&der])].concat());
    let endless: Vec<u8> = {
        let mut wire = handshake_record(&[&hello[..], &[11, 0, 0xff, 0xff]].concat());
        (0..200).for_each(|_| wire.extend(handshake_record(&[0; 100])));
        wire
    };
    let mut malformed = certificate(&[&der]);
    malformed[9] ^= 1;
    let first: Vec<(&str, Vec<u8>)> = vec![
        ("closed", handshake_record(&hello)),
        ("another message", handshake_record(&[hello.clone(), message(12, &[0; 9])].concat())),
        ("an alert", [handshake_record(&hello), vec![21, 3, 3, 0, 2, 2, 80]].concat()),
        ("no handshake record", [handshake_record(&hello), vec![23, 3, 3, 0, 1, 0]].concat()),
        ("empty record", [handshake_record(&hello), vec![22, 3, 3, 0, 0]].concat()),
        ("no entry", handshake_record(&[hello.clone(), certificate(&[])].concat())),
        ("too long", handshake_record(&[&hello[..], &[11, 0xff, 0xff, 0xff]].concat())),
        ("wrong length", handshake_record(&[hello.clone(), malformed].concat())),
        ("too short", endless),
    ];
    for (what, bytes) in first {
        let r = run("tls", server(bytes, NOTHING_FITS.to_vec()).0);
        assert!(keys(&r).is_empty(), "{what}");
        assert_eq!(certificate_gaps(&r).len(), 1, "{what}: {:?}", r.gaps);
        assert!(certificate_gaps(&r)[0].contains("was not read"), "{what}: {:?}", r.gaps);
    }
    // The second question: an answer that says no, and those that say nothing.
    let rsa_hello = handshake_record(&server_hello(RSA_SUITE));
    let second: Vec<(&str, Vec<u8>, usize)> = vec![
        ("nothing fits", NOTHING_FITS.to_vec(), 0),
        ("closed", vec![], 1),
        ("internal_error", vec![21, 3, 3, 0, 2, 2, 80], 1),
        // U6A-2: it took this version a moment before.
        ("protocol_version", vec![21, 3, 3, 0, 2, 2, 70], 1),
        ("an older version", handshake_record(&message(2, &[&[3, 1][..], &[7; 32], &[0, 0xc0, 0x14, 0]].concat())), 1),
        ("no certificate", rsa_hello, 1),
    ];
    for (what, bytes, gaps) in second {
        let r = run("tls", server(good.clone(), bytes).0);
        assert_eq!(keys(&r), ["ECDSA-P256"], "{what}");
        assert_eq!(certificate_gaps(&r).len(), gaps, "{what}: {:?}", r.gaps);
    }
}

/// U68A-3: a server that ends the handshake while the client still writes.
/// Its alert says what it wants, and a write that fails first hid it.
#[test]
fn an_alert_sent_before_the_client_was_done_is_read() {
    let ca = rcgen::generate_simple_self_signed(vec!["client.test".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.cert.der().clone()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["early.test".into()]).unwrap().self_signed(&key).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![cert.der().clone()], rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into())
        .unwrap();
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            let config = config.clone();
            std::thread::spawn(move || {
                let mut conn = rustls::ServerConnection::new(config).unwrap();
                while conn.is_handshaking() && conn.complete_io(&mut s).is_ok() {}
                // The rest of what the client sends finds the connection gone.
            });
        }
    });
    for _ in 0..20 {
        let r = run("tls", port);
        assert!(r.gaps.is_empty(), "{:?}", r.gaps);
    }
}
