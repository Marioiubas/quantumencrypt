//! `smtp-starttls` targets (workstream 08-02): a scripted in-process SMTP
//! responder on 127.0.0.1 upgrades to a rustls server with an rcgen
//! certificate after `STARTTLS`, and records every plaintext byte the probe
//! sends before TLS starts.

use aegisq_core::{AssetKind, Finding, ProtocolInfo};
use aegisq_probe::allow::AllowList;
use aegisq_probe::starttls::smtp;
use aegisq_probe::{probe, probe_with, Contact, Outcome, ProbeOptions, ProbeResult};
use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The exact bytes docs/ALLOWLIST.md and THREAT_MODEL T8 document.
const EHLO: &[u8] = b"EHLO aegisq-probe\r\n";
const STARTTLS: &[u8] = b"STARTTLS\r\n";

const GREETING: &[u8] = b"220-mail.probe-test.local ESMTP\r\n220 ready\r\n";
const EHLO_OK: &[u8] = b"250-mail.probe-test.local greets you\r\n250-PIPELINING\r\n250-SIZE 10240000\r\n250-starttls\r\n250 8BITMIME\r\n";
const EHLO_NO_STARTTLS: &[u8] = b"250-mail.probe-test.local\r\n250-PIPELINING\r\n250 8BITMIME\r\n";
const READY: &[u8] = b"220 2.0.0 Ready to start TLS\r\n";

/// What the scripted responder says. Lines the probe sends are answered by
/// their command; anything after a 220 reply to STARTTLS is TLS.
#[derive(Clone)]
struct Script {
    greeting: Vec<u8>,
    ehlo: Vec<u8>,
    starttls: Vec<u8>,
}

impl Script {
    fn good() -> Self {
        Script { greeting: GREETING.to_vec(), ehlo: EHLO_OK.to_vec(), starttls: READY.to_vec() }
    }
}

type Captured = Arc<Mutex<Vec<Vec<u8>>>>;

fn tls_config() -> Arc<ServerConfig> {
    use aws_lc_rs::kx_group::{SECP256R1, X25519, X25519MLKEM768};
    let ck = rcgen::generate_simple_self_signed(vec!["mail.probe-test.local".into()]).unwrap();
    let cert = CertificateDer::from(ck.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der()));
    let provider = CryptoProvider { kx_groups: vec![X25519MLKEM768, X25519, SECP256R1], ..aws_lc_rs::default_provider() };
    Arc::new(
        ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap(),
    )
}

/// Read one line byte by byte (never past its newline, so no TLS byte is
/// consumed), or `None` at end of stream.
fn read_line(s: &mut TcpStream) -> Option<Vec<u8>> {
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    loop {
        match s.read(&mut b) {
            Ok(0) | Err(_) => return (!line.is_empty()).then_some(line),
            Ok(_) => {
                line.push(b[0]);
                if b[0] == b'\n' || line.len() > 4096 {
                    return Some(line);
                }
            }
        }
    }
}

fn serve_tls(cfg: Arc<ServerConfig>, mut sock: TcpStream) {
    let mut conn = ServerConnection::new(cfg).unwrap();
    while conn.is_handshaking() {
        if conn.complete_io(&mut sock).is_err() {
            return;
        }
    }
    let mut buf = [0u8; 64];
    loop {
        match conn.complete_io(&mut sock) {
            Ok((0, 0)) | Err(_) => return,
            Ok(_) => {
                if let Ok(0) = conn.reader().read(&mut buf) {
                    return;
                }
            }
        }
    }
}

/// Start the scripted responder; returns its port and, per connection, the
/// plaintext bytes the probe sent before TLS (or before it closed).
fn responder(script: Script) -> (u16, Captured) {
    let cfg = tls_config();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured: Captured = Arc::default();
    let out = captured.clone();
    std::thread::spawn(move || {
        for sock in listener.incoming() {
            let Ok(mut sock) = sock else { continue };
            let (cfg, script, out) = (cfg.clone(), script.clone(), out.clone());
            std::thread::spawn(move || {
                sock.set_read_timeout(Some(Duration::from_secs(5))).ok();
                let mut seen = Vec::new();
                let _ = sock.write_all(&script.greeting);
                let mut tls = false;
                while let Some(line) = read_line(&mut sock) {
                    seen.extend_from_slice(&line);
                    let reply: &[u8] = if line == EHLO {
                        &script.ehlo
                    } else if line == STARTTLS {
                        tls = script.starttls.starts_with(b"220 ");
                        &script.starttls
                    } else {
                        b"500 5.5.2 unrecognised command\r\n"
                    };
                    let _ = sock.write_all(reply);
                    if tls {
                        break;
                    }
                }
                out.lock().unwrap().push(seen);
                if tls {
                    serve_tls(cfg, sock);
                }
            });
        }
    });
    (port, captured)
}

/// A server that sends `bytes` on every connection, then (with `close`)
/// closes its sending side, and reads until the probe closes, recording what
/// it received.
fn raw_server(bytes: Vec<u8>, close: bool) -> (u16, Captured) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured: Captured = Arc::default();
    let out = captured.clone();
    std::thread::spawn(move || {
        for sock in listener.incoming() {
            let Ok(mut sock) = sock else { continue };
            let (bytes, out) = (bytes.clone(), out.clone());
            std::thread::spawn(move || {
                sock.set_read_timeout(Some(Duration::from_secs(10))).ok();
                let _ = sock.write_all(&bytes);
                if close {
                    let _ = sock.shutdown(std::net::Shutdown::Write);
                }
                let mut seen = Vec::new();
                let _ = sock.read_to_end(&mut seen);
                out.lock().unwrap().push(seen);
            });
        }
    });
    (port, captured)
}

fn targets(port: u16) -> Vec<aegisq_probe::allow::Target> {
    let list = AllowList::from_toml(&format!("[[target]]\nhost = \"127.0.0.1\"\nport = {port}\nprotocol = \"smtp-starttls\"\n")).unwrap();
    list.select(&[]).unwrap()
}

fn run_with(port: u16, timeout: Duration) -> ProbeResult {
    probe(&targets(port), &ProbeOptions { timeout, ..Default::default() })
}

fn run(port: u16) -> ProbeResult {
    run_with(port, Duration::from_secs(5))
}

/// Wait until the responder has recorded `n` connections.
fn connections(c: &Captured, n: usize) -> Vec<Vec<u8>> {
    let t0 = Instant::now();
    while c.lock().unwrap().len() < n && t0.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(10));
    }
    c.lock().unwrap().clone()
}

fn summary(fs: &[Finding]) -> &Finding {
    fs.iter().find(|f| f.detector == "probe.tls").expect("a live key-exchange finding")
}

fn info(f: &Finding) -> &ProtocolInfo {
    match &f.asset {
        AssetKind::Protocol(p) => p,
        _ => unreachable!(),
    }
}

/// A refused or failed STARTTLS: no finding, one clear warning, the outcome
/// `failed` (the server was reached), and the address recorded.
fn assert_refused(r: &ProbeResult, port: u16, needle: &str) {
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert_eq!(r.warnings.len(), 1, "{:?}", r.warnings);
    let w = &r.warnings[0];
    assert!(w.starts_with(&format!("smtp-starttls://127.0.0.1:{port} (127.0.0.1): ")), "{w}");
    assert!(w.contains(needle), "expected {needle:?} in {w:?}");
    assert!(!w.chars().any(char::is_control), "{w:?}");
    assert_eq!(r.contacts[0].outcome, Outcome::Failed, "{:?}", r.contacts);
    assert_eq!(r.contacts[0].address, Some("127.0.0.1".parse().unwrap()));
    assert_eq!(r.contacts[0].detail.as_deref(), w.split_once("): ").map(|x| x.1));
    assert_eq!(r.stats.reachable, 1);
    assert_eq!(r.stats.tls_handshakes, 0);
}

#[test]
fn the_documented_commands_are_exactly_ehlo_and_starttls() {
    assert_eq!(smtp::EHLO, EHLO);
    assert_eq!(smtp::STARTTLS, STARTTLS);
}

#[test]
fn smtp_starttls_yields_tls_findings_with_the_negotiated_group() {
    let (port, _) = responder(Script::good());
    let r = run(port);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    let s = summary(&r.findings);
    let p = info(s);
    assert_eq!(p.protocol, "tls");
    assert!(p.pq_offered, "{s:?}");
    assert!(s.evidence.contains("negotiated X25519MLKEM768 over TLS 1.3"), "{}", s.evidence);
    assert!(s.notes.iter().any(|n| n.contains("SMTP STARTTLS")), "{:?}", s.notes);
    let location = format!("smtp-starttls://127.0.0.1:{port}");
    assert!(r.findings.iter().all(|f| f.location.path == location && f.address.as_deref() == Some("127.0.0.1")));
    assert!(r.findings.iter().any(|f| f.detector == "probe.tls.group"));
    assert!(r.findings.iter().any(|f| f.detector == "probe.tls.certificate"));
    assert_eq!(r.contacts[0].outcome, Outcome::Ok);
    assert_eq!(r.contacts[0].target, location);
    assert_eq!(r.stats.reachable, 1);
    assert!(r.stats.tls_handshakes >= 1);
}

/// Every connection, before TLS starts, carries exactly the documented EHLO
/// and STARTTLS lines and nothing else.
#[test]
fn the_probe_sends_exactly_the_documented_bytes() {
    let (port, captured) = responder(Script::good());
    let r = run(port);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    // One connection per TLS handshake (TLS 1.2 is refused by this server,
    // after STARTTLS succeeded on that connection too), and one for the
    // certificate of the other kind of key.
    let seen = connections(&captured, 8);
    assert_eq!(seen.len(), 8, "{seen:?}");
    let expected = [EHLO, STARTTLS].concat();
    for s in &seen {
        assert_eq!(s, &expected, "sent {:?}", String::from_utf8_lossy(s));
    }
}

#[test]
fn starttls_not_advertised_is_refused_without_sending_it() {
    let (port, captured) = responder(Script { ehlo: EHLO_NO_STARTTLS.to_vec(), ..Script::good() });
    let r = run(port);
    assert_refused(&r, port, "STARTTLS refused: not advertised in the EHLO reply");
    let seen = connections(&captured, 1);
    assert_eq!(seen, [EHLO.to_vec()], "only EHLO is sent, on one connection");
}

#[test]
fn a_454_reply_is_refused() {
    let (port, captured) =
        responder(Script { starttls: b"454 4.7.0 TLS not available due to temporary reason\r\n".to_vec(), ..Script::good() });
    let r = run(port);
    assert_refused(&r, port, "STARTTLS refused: the server answered 454 4.7.0 TLS not available");
    assert_eq!(connections(&captured, 1), [[EHLO, STARTTLS].concat()]);
}

#[test]
fn a_greeting_other_than_220_is_refused() {
    let (port, captured) = responder(Script { greeting: b"554 5.3.2 no service for you\r\n".to_vec(), ..Script::good() });
    let r = run(port);
    assert_refused(&r, port, "STARTTLS refused: the server greeted with 554 5.3.2 no service for you");
    assert_eq!(connections(&captured, 1), [Vec::<u8>::new()], "nothing is sent after a refusing greeting");
}

#[test]
fn an_ehlo_error_is_refused() {
    let (port, _) = responder(Script { ehlo: b"502 5.5.1 command not implemented\r\n".to_vec(), ..Script::good() });
    assert_refused(&run(port), port, "STARTTLS refused: EHLO was answered 502");
}

/// Garbage, protocol violations and oversized replies end in one clear
/// warning: no panic, no finding, and nothing sent beyond EHLO.
#[test]
fn garbage_is_a_clean_error() {
    let long_line = [b"220 ".to_vec(), vec![b'a'; 600], b"\r\n".to_vec()].concat();
    let many_lines = [b"220-x\r\n".repeat(64), b"220 y\r\n".to_vec()].concat();
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec(), "malformed SMTP reply"),
        (b"SSH-2.0-OpenSSH_9.9\r\n".to_vec(), "malformed SMTP reply"),
        (vec![0x16, 0x03, 0x01, 0x00, 0x05, 0xff, 0x00, 0x0a, 0x0d, 0x0a], "malformed SMTP reply"),
        (b"220-first\r\n250 second\r\n".to_vec(), "malformed SMTP reply"),
        (b"220\x1b[31m red\r\n".to_vec(), "STARTTLS"),
        (long_line, "longer than 512 bytes"),
        (many_lines, "more than 64 lines"),
        (b"220-incomplete\r\n".to_vec(), "connection closed"),
        (Vec::new(), "connection closed"),
    ];
    for (bytes, needle) in cases {
        let (port, captured) = raw_server(bytes.clone(), true);
        let r = run_with(port, Duration::from_secs(2));
        assert_refused(&r, port, needle);
        for s in connections(&captured, 1) {
            assert!(s.is_empty() || s == EHLO, "for {:?} the probe sent {:?}", String::from_utf8_lossy(&bytes), s);
        }
    }
}

/// A server that sends data after its 220 reply to STARTTLS, before the
/// client's ClientHello, is refused: those bytes would otherwise be read as
/// TLS (the STARTTLS response-injection pattern).
#[test]
fn data_after_the_starttls_reply_is_refused() {
    let (port, _) = responder(Script { starttls: b"220 go ahead\r\n250 injected\r\n".to_vec(), ..Script::good() });
    assert_refused(&run(port), port, "unexpected data after the server's reply");
}

/// A server that greets and then says nothing is cut off by the timeout,
/// once, and reported.
#[test]
fn a_silent_server_times_out() {
    let (port, captured) = raw_server(b"220-still thinking\r\n".to_vec(), false);
    let t0 = Instant::now();
    let r = run_with(port, Duration::from_secs(1));
    assert!(t0.elapsed() < Duration::from_secs(4), "took {:?}", t0.elapsed());
    assert_refused(&r, port, "timed out");
    assert!(connections(&captured, 1).iter().all(|s| s.is_empty()));
}

/// The audit callback sees an attempt and then the failed outcome with the
/// refusal as its detail.
#[test]
fn a_refusal_reaches_the_audit_log() {
    let (port, _) = responder(Script { ehlo: EHLO_NO_STARTTLS.to_vec(), ..Script::good() });
    let mut seen: Vec<Contact> = Vec::new();
    probe_with(&targets(port), &ProbeOptions::default(), &mut |c| {
        seen.push(c.clone());
        Ok(())
    })
    .unwrap();
    let outcomes: Vec<Outcome> = seen.iter().map(|c| c.outcome).collect();
    assert_eq!(outcomes, [Outcome::Attempt, Outcome::Failed]);
    assert!(seen[1].detail.as_deref().is_some_and(|d| d.contains("STARTTLS refused")), "{seen:?}");
}
