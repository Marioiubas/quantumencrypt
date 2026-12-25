//! `ldap-starttls` and `postgres-starttls` targets (workstream 08-04): scripted
//! in-process LDAP and PostgreSQL responders on 127.0.0.1 answer the probe's
//! one plaintext request and, when they agree, hand the socket to a rustls
//! server with an rcgen certificate. Every plaintext byte the probe sends
//! before TLS starts is recorded.

use aegisq_core::{AssetKind, Finding};
use aegisq_probe::allow::AllowList;
use aegisq_probe::starttls::{ldap, postgres};
use aegisq_probe::{probe, probe_with, Contact, Outcome, ProbeOptions, ProbeResult};
use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The exact bytes docs/ALLOWLIST.md and THREAT_MODEL T8 document: an LDAPv3
/// ExtendedRequest, message ID 1, for the StartTLS OID 1.3.6.1.4.1.1466.20037
/// (RFC 4511 §4.14.1), and a PostgreSQL SSLRequest (length 8, code 80877103).
const LDAP_REQUEST: &[u8] = b"\x30\x1d\x02\x01\x01\x77\x18\x80\x161.3.6.1.4.1.1466.20037";
const PG_REQUEST: &[u8] = &[0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f];

/// An ExtendedResponse to message 1 with the given result code and
/// diagnostic message, short-form lengths, optionally naming the StartTLS
/// OID as its responseName (as OpenLDAP does).
fn ldap_response(id: u8, code: u8, diagnostic: &str, name: bool) -> Vec<u8> {
    let mut op = vec![0x0a, 0x01, code, 0x04, 0x00, 0x04, diagnostic.len() as u8];
    op.extend_from_slice(diagnostic.as_bytes());
    if name {
        op.extend_from_slice(b"\x8a\x161.3.6.1.4.1.1466.20037");
    }
    let mut msg = vec![0x02, 0x01, id, 0x78, op.len() as u8];
    msg.extend(op);
    [vec![0x30, msg.len() as u8], msg].concat()
}

/// The success response with four-byte long-form lengths everywhere, as
/// Active Directory writes them.
fn ldap_response_long_form() -> Vec<u8> {
    let long = |tag: u8, v: &[u8]| [vec![tag, 0x84], (v.len() as u32).to_be_bytes().to_vec(), v.to_vec()].concat();
    let op = [long(0x0a, &[0]), long(0x04, b""), long(0x04, b"")].concat();
    let msg = [long(0x02, &[1]), long(0x78, &op)].concat();
    long(0x30, &msg)
}

type Captured = Arc<Mutex<Vec<Vec<u8>>>>;

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Ldap,
    Postgres,
}

impl Kind {
    fn scheme(self) -> &'static str {
        match self {
            Kind::Ldap => "ldap-starttls",
            Kind::Postgres => "postgres-starttls",
        }
    }
}

fn tls_config() -> Arc<ServerConfig> {
    use aws_lc_rs::kx_group::{SECP256R1, X25519, X25519MLKEM768};
    let ck = rcgen::generate_simple_self_signed(vec!["db.probe-test.local".into()]).unwrap();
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

/// Read up to `n` bytes, stopping early at end of stream or a read error.
fn read_up_to(s: &mut TcpStream, n: usize) -> Vec<u8> {
    let mut got = Vec::new();
    let mut b = [0u8; 1];
    while got.len() < n {
        match s.read(&mut b) {
            Ok(1) => got.push(b[0]),
            _ => break,
        }
    }
    got
}

/// The client's request, byte by byte and never past its end (so no TLS
/// byte is consumed): for LDAP one BER element with a short-form length, for
/// PostgreSQL eight bytes.
fn read_request(kind: Kind, s: &mut TcpStream) -> Vec<u8> {
    match kind {
        Kind::Postgres => read_up_to(s, 8),
        Kind::Ldap => {
            let mut head = read_up_to(s, 2);
            if head.len() == 2 && head[1] < 0x80 {
                let body = read_up_to(s, usize::from(head[1]));
                head.extend(body);
            }
            head
        }
    }
}

/// Start a scripted responder: on each connection it reads the request,
/// answers `reply` and, when `tls` is set, serves TLS (otherwise it closes
/// its sending side). Returns its port and,
/// per connection, the plaintext bytes the probe sent before TLS (or before
/// it closed).
fn responder(kind: Kind, reply: Vec<u8>, tls: bool) -> (u16, Captured) {
    let cfg = tls_config();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured: Captured = Arc::default();
    let out = captured.clone();
    std::thread::spawn(move || {
        for sock in listener.incoming() {
            let Ok(mut sock) = sock else { continue };
            let (cfg, reply, out) = (cfg.clone(), reply.clone(), out.clone());
            std::thread::spawn(move || {
                sock.set_read_timeout(Some(Duration::from_secs(5))).ok();
                let seen = read_request(kind, &mut sock);
                let complete = seen.len() == if kind == Kind::Ldap { LDAP_REQUEST.len() } else { 8 };
                if complete {
                    let _ = sock.write_all(&reply);
                }
                if complete && tls {
                    out.lock().unwrap().push(seen);
                    serve_tls(cfg, sock);
                } else {
                    // Close the sending side, then record whatever else the
                    // probe sends before it closes.
                    let _ = sock.shutdown(std::net::Shutdown::Write);
                    let mut rest = Vec::new();
                    let _ = sock.read_to_end(&mut rest);
                    out.lock().unwrap().push([seen, rest].concat());
                }
            });
        }
    });
    (port, captured)
}

/// A server that sends `bytes` on every connection as soon as it is opened,
/// then (with `close`) closes its sending side, and records what it receives
/// until the probe closes.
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

fn targets(kind: Kind, port: u16) -> Vec<aegisq_probe::allow::Target> {
    let text = format!("[[target]]\nhost = \"127.0.0.1\"\nport = {port}\nprotocol = \"{}\"\n", kind.scheme());
    AllowList::from_toml(&text).unwrap().select(&[]).unwrap()
}

fn run_with(kind: Kind, port: u16, timeout: Duration) -> ProbeResult {
    probe(&targets(kind, port), &ProbeOptions { timeout, ..Default::default() })
}

fn run(kind: Kind, port: u16) -> ProbeResult {
    run_with(kind, port, Duration::from_secs(5))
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

/// TLS findings through STARTTLS: the negotiated hybrid group, located at
/// the STARTTLS endpoint, with a note naming how TLS was reached.
fn assert_tls_findings(kind: Kind, port: u16, r: &ProbeResult, note: &str) {
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    let s = summary(&r.findings);
    let AssetKind::Protocol(p) = &s.asset else { unreachable!() };
    assert_eq!(p.protocol, "tls");
    assert!(p.pq_offered, "{s:?}");
    assert!(s.evidence.contains("negotiated X25519MLKEM768 over TLS 1.3"), "{}", s.evidence);
    assert!(s.notes.iter().any(|n| n.contains(note) && n.contains("TLS 1.0/1.1 acceptance was not tested")), "{:?}", s.notes);
    let location = format!("{}://127.0.0.1:{port}", kind.scheme());
    assert!(r.findings.iter().all(|f| f.location.path == location && f.address.as_deref() == Some("127.0.0.1")));
    assert!(r.findings.iter().any(|f| f.detector == "probe.tls.group"));
    assert!(r.findings.iter().any(|f| f.detector == "probe.tls.certificate"));
    assert_eq!(r.contacts[0].outcome, Outcome::Ok);
    assert_eq!(r.contacts[0].target, location);
    assert_eq!(r.stats.reachable, 1);
    assert!(r.stats.tls_handshakes >= 1);
}

/// A refused or failed STARTTLS: no finding, one clear warning, the outcome
/// `failed` (the server was reached), and the address recorded.
fn assert_refused(kind: Kind, r: &ProbeResult, port: u16, needle: &str) {
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert_eq!(r.warnings.len(), 1, "{:?}", r.warnings);
    let w = &r.warnings[0];
    assert!(w.starts_with(&format!("{}://127.0.0.1:{port} (127.0.0.1): ", kind.scheme())), "{w}");
    assert!(w.contains(needle), "expected {needle:?} in {w:?}");
    assert!(!w.chars().any(char::is_control), "{w:?}");
    assert_eq!(r.contacts[0].outcome, Outcome::Failed, "{:?}", r.contacts);
    assert_eq!(r.contacts[0].address, Some("127.0.0.1".parse().unwrap()));
    assert_eq!(r.contacts[0].detail.as_deref(), w.split_once("): ").map(|x| x.1));
    assert_eq!(r.stats.reachable, 1);
    assert_eq!(r.stats.tls_handshakes, 0);
}

#[test]
fn the_documented_requests_are_exactly_these_bytes() {
    assert_eq!(ldap::REQUEST, LDAP_REQUEST);
    assert_eq!(LDAP_REQUEST.len(), 31);
    assert_eq!(postgres::SSL_REQUEST, PG_REQUEST);
    assert_eq!(u32::from_be_bytes(PG_REQUEST[4..].try_into().unwrap()), 80877103);
}

// --- LDAP --------------------------------------------------------------------

#[test]
fn ldap_starttls_yields_tls_findings_with_the_negotiated_group() {
    let (port, _) = responder(Kind::Ldap, ldap_response(1, 0, "", true), true);
    let r = run(Kind::Ldap, port);
    assert_tls_findings(Kind::Ldap, port, &r, "LDAP StartTLS");
}

#[test]
fn ldap_long_form_lengths_are_accepted() {
    let (port, _) = responder(Kind::Ldap, ldap_response_long_form(), true);
    let r = run(Kind::Ldap, port);
    assert_tls_findings(Kind::Ldap, port, &r, "LDAP StartTLS");
}

/// Every connection, before TLS starts, carries exactly the documented
/// ExtendedRequest and nothing else.
#[test]
fn the_probe_sends_exactly_the_ldap_request() {
    let (port, captured) = responder(Kind::Ldap, ldap_response(1, 0, "", false), true);
    let r = run(Kind::Ldap, port);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    // One connection per TLS handshake (TLS 1.2 is refused by this server,
    // after StartTLS succeeded on that connection too), and one for the
    // certificate of the other kind of key.
    let seen = connections(&captured, 8);
    assert_eq!(seen.len(), 8, "{seen:?}");
    for s in &seen {
        assert_eq!(s, LDAP_REQUEST, "sent {s:02x?}");
    }
}

#[test]
fn ldap_non_success_result_codes_are_refused() {
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (
            ldap_response(1, 2, "unsupported extended operation", false),
            "STARTTLS refused: the server answered result code 2 (protocolError): unsupported extended operation",
        ),
        (ldap_response(1, 52, "", true), "STARTTLS refused: the server answered result code 52 (unavailable)"),
        (ldap_response(1, 1, "TLS already started", false), "STARTTLS refused: the server answered result code 1 (operationsError)"),
        (ldap_response(1, 99, "", false), "STARTTLS refused: the server answered result code 99"),
        // A notice of disconnection: an unsolicited notification, message ID 0.
        (
            ldap_response(0, 52, "server shutting down", false),
            "STARTTLS refused: the server sent an unsolicited notification: result code 52 (unavailable): server shutting down",
        ),
    ];
    for (reply, needle) in cases {
        let (port, captured) = responder(Kind::Ldap, reply, false);
        let r = run(Kind::Ldap, port);
        assert_refused(Kind::Ldap, &r, port, needle);
        assert_eq!(connections(&captured, 1), [LDAP_REQUEST.to_vec()], "only the request is sent, on one connection");
    }
}

/// Garbage, protocol violations and oversized responses end in one clear
/// warning: no panic, no finding, and nothing sent beyond the request.
#[test]
fn ldap_garbage_is_a_clean_error() {
    let ok = ldap_response(1, 0, "", false);
    let mut other_op = ok.clone();
    other_op[5] = 0x61; // a BindResponse
    let mut indefinite = ok.clone();
    indefinite[1] = 0x80;
    // Sixty nested SEQUENCEs: the parser never descends into them.
    let deep = (0..60).fold(Vec::new(), |inner, _| [vec![0x30, inner.len() as u8], inner].concat());
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec(), "malformed LDAP response"),
        (b"220 mx.example ESMTP\r\n".to_vec(), "malformed LDAP response"),
        (ldap_response(2, 0, "", false), "a response to message ID 2"),
        (other_op, "not an ExtendedResponse"),
        (indefinite, "indefinite length"),
        (b"\x30\x84\x7f\xff\xff\xff".to_vec(), "longer than"),
        (b"\x30\x89\x01\x02\x03\x04\x05\x06\x07\x08\x09".to_vec(), "length"),
        (b"\x3f\x81\x01\x00".to_vec(), "malformed LDAP response"),
        (deep, "malformed LDAP response"),
        (b"\x30\x0c\x02\x01\x01\x78\x07\x0a\x01".to_vec(), "connection closed"),
        (b"\x30\x05\x02\x01\x01\x78\x07".to_vec(), "overruns"),
        (Vec::new(), "connection closed"),
    ];
    for (bytes, needle) in cases {
        let (port, captured) = responder(Kind::Ldap, bytes.clone(), false);
        let r = run_with(Kind::Ldap, port, Duration::from_secs(2));
        assert_refused(Kind::Ldap, &r, port, needle);
        assert!(r.warnings[0].contains("STARTTLS failed: malformed LDAP response") || needle == "connection closed", "{:?}", r.warnings);
        for s in connections(&captured, 1) {
            assert_eq!(s, LDAP_REQUEST, "for {bytes:02x?} the probe sent {s:02x?}");
        }
    }
}

/// A server that sends data after its success response, before the
/// client's ClientHello, is refused: those bytes would otherwise be read as
/// TLS (the STARTTLS response-injection pattern).
#[test]
fn data_after_the_ldap_response_is_refused() {
    let reply = [ldap_response(1, 0, "", false), b"\x16\x03\x01".to_vec()].concat();
    let (port, _) = responder(Kind::Ldap, reply, true);
    assert_refused(Kind::Ldap, &run(Kind::Ldap, port), port, "unexpected data after the server's reply");
}

/// A server that sends before it is asked anything is not an LDAP server.
#[test]
fn an_ldap_server_that_speaks_first_is_an_error() {
    let (port, captured) = raw_server(b"220 mx.example ESMTP\r\n".to_vec(), false);
    let r = run_with(Kind::Ldap, port, Duration::from_secs(1));
    assert_refused(Kind::Ldap, &r, port, "malformed LDAP response");
    assert_eq!(connections(&captured, 1), [LDAP_REQUEST.to_vec()]);
}

#[test]
fn a_silent_ldap_server_times_out() {
    let (port, captured) = raw_server(Vec::new(), false);
    let t0 = Instant::now();
    let r = run_with(Kind::Ldap, port, Duration::from_secs(1));
    assert!(t0.elapsed() < Duration::from_secs(4), "took {:?}", t0.elapsed());
    assert_refused(Kind::Ldap, &r, port, "timed out");
    assert_eq!(connections(&captured, 1), [LDAP_REQUEST.to_vec()]);
}

// --- PostgreSQL --------------------------------------------------------------

#[test]
fn postgres_starttls_yields_tls_findings_with_the_negotiated_group() {
    let (port, _) = responder(Kind::Postgres, b"S".to_vec(), true);
    let r = run(Kind::Postgres, port);
    assert_tls_findings(Kind::Postgres, port, &r, "PostgreSQL SSLRequest");
}

#[test]
fn the_probe_sends_exactly_the_ssl_request() {
    let (port, captured) = responder(Kind::Postgres, b"S".to_vec(), true);
    let r = run(Kind::Postgres, port);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    let seen = connections(&captured, 8);
    assert_eq!(seen.len(), 8, "{seen:?}");
    for s in &seen {
        assert_eq!(s, PG_REQUEST, "sent {s:02x?}");
    }
}

#[test]
fn postgres_n_and_error_replies_are_refused() {
    // An ErrorResponse, as a server too old for SSLRequest sends.
    let error = b"E\x00\x00\x00\x2aSFATAL\x00C0A000\x00Munsupported frontend protocol\x00\x00".to_vec();
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (b"N".to_vec(), "STARTTLS refused: the server answered 'N' (SSL is not available)"),
        (error, "STARTTLS refused: the server answered with an error message ('E') instead of 'S' or 'N'"),
    ];
    for (reply, needle) in cases {
        let (port, captured) = responder(Kind::Postgres, reply, false);
        let r = run(Kind::Postgres, port);
        assert_refused(Kind::Postgres, &r, port, needle);
        assert_eq!(connections(&captured, 1), [PG_REQUEST.to_vec()], "only the request is sent, on one connection");
    }
}

#[test]
fn postgres_garbage_is_a_clean_error() {
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec(), "STARTTLS failed: malformed PostgreSQL response: expected 'S' or 'N', got 0x48"),
        (vec![0x16, 0x03, 0x01], "expected 'S' or 'N', got 0x16"),
        (b"\x1b[2J".to_vec(), "got 0x1b"),
        (Vec::new(), "connection closed"),
    ];
    for (bytes, needle) in cases {
        let (port, captured) = responder(Kind::Postgres, bytes.clone(), false);
        let r = run_with(Kind::Postgres, port, Duration::from_secs(2));
        assert_refused(Kind::Postgres, &r, port, needle);
        assert_eq!(connections(&captured, 1), [PG_REQUEST.to_vec()], "for {bytes:02x?}");
    }
}

/// Bytes arriving with the 'S' would be read as TLS (CVE-2021-23214 is the
/// server-side form of this pattern): refused.
#[test]
fn data_after_the_s_is_refused() {
    let (port, _) = responder(Kind::Postgres, b"S\x16\x03\x01\x00".to_vec(), true);
    assert_refused(Kind::Postgres, &run(Kind::Postgres, port), port, "unexpected data after the server's reply");
}

#[test]
fn a_silent_postgres_server_times_out() {
    let (port, captured) = raw_server(Vec::new(), false);
    let t0 = Instant::now();
    let r = run_with(Kind::Postgres, port, Duration::from_secs(1));
    assert!(t0.elapsed() < Duration::from_secs(4), "took {:?}", t0.elapsed());
    assert_refused(Kind::Postgres, &r, port, "timed out");
    assert_eq!(connections(&captured, 1), [PG_REQUEST.to_vec()]);
}

/// The audit callback sees an attempt and then the failed outcome with the
/// refusal as its detail.
#[test]
fn a_refusal_reaches_the_audit_log() {
    for (kind, reply) in [(Kind::Postgres, b"N".to_vec()), (Kind::Ldap, ldap_response(1, 53, "", false))] {
        let (port, _) = responder(kind, reply, false);
        let mut seen: Vec<Contact> = Vec::new();
        probe_with(&targets(kind, port), &ProbeOptions::default(), &mut |c| {
            seen.push(c.clone());
            Ok(())
        })
        .unwrap();
        let outcomes: Vec<Outcome> = seen.iter().map(|c| c.outcome).collect();
        assert_eq!(outcomes, [Outcome::Attempt, Outcome::Failed]);
        assert!(seen[1].detail.as_deref().is_some_and(|d| d.contains("STARTTLS refused")), "{seen:?}");
    }
}
