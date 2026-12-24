//! Hybrid TLS 1.3 interoperability: rustls (aws-lc-rs) against Go crypto/tls.
//!
//! Builds `tools/interop/go-tls` and runs each pairing on loopback with a
//! fresh certificate. Clients validate the certificate and exchange one
//! line of application data. Go 1.24 cannot report the negotiated group, so
//! it is read on the rustls side of every connection.
//!
//! Skipped when `go` is not installed, unless `AEGISQ_REQUIRE_INTEROP=1`
//! (CI sets it).

use aegisq_probe::tls::probe;
use rustls::crypto::aws_lc_rs::kx_group::{X25519, X25519MLKEM768};
use rustls::crypto::{aws_lc_rs, CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::version::TLS13;
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

const HYBRID: &str = "X25519MLKEM768";
const TIMEOUT: Duration = Duration::from_secs(10);

struct Fixture {
    _dir: tempfile::TempDir,
    go: PathBuf,
    cert_pem: PathBuf,
    key_pem: PathBuf,
    cert: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
}

/// Build the Go helper, or `None` (skip) when Go is not installed.
fn fixture() -> Option<Fixture> {
    let required = std::env::var("AEGISQ_REQUIRE_INTEROP").is_ok_and(|v| v == "1");
    if Command::new("go").arg("version").output().is_err() {
        assert!(!required, "AEGISQ_REQUIRE_INTEROP=1 but `go` is not installed");
        eprintln!("skipping Go interop: `go` is not installed");
        return None;
    }
    let dir = tempfile::tempdir().unwrap();
    let go = dir.path().join("go-tls");
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/interop/go-tls");
    let out = Command::new("go").args(["build", "-o"]).arg(&go).arg(".").current_dir(&src).output().unwrap();
    assert!(out.status.success(), "go build: {}", String::from_utf8_lossy(&out.stderr));

    let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let (cert_pem, key_pem) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
    std::fs::write(&cert_pem, ck.cert.pem()).unwrap();
    std::fs::write(&key_pem, ck.key_pair.serialize_pem()).unwrap();
    Some(Fixture {
        go,
        cert_pem,
        key_pem,
        cert: CertificateDer::from(ck.cert.der().to_vec()),
        key: PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der()),
        _dir: dir,
    })
}

/// A running Go server; stopped by closing its stdin when dropped.
struct GoServer {
    child: Child,
    port: u16,
}

impl Drop for GoServer {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        for _ in 0..50 {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn go_server(f: &Fixture, groups: &str, godebug: &str) -> GoServer {
    let mut cmd = Command::new(&f.go);
    cmd.arg("server").arg("-cert").arg(&f.cert_pem).arg("-key").arg(&f.key_pem).args(["-groups", groups]);
    let mut child = cmd.env("GODEBUG", godebug).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
    let port = line.trim().rsplit(':').next().and_then(|p| p.parse().ok()).unwrap_or_else(|| panic!("go server said {line:?}"));
    GoServer { child, port }
}

fn go_client(f: &Fixture, port: u16, groups: &str, godebug: &str) -> Result<String, String> {
    let out = Command::new(&f.go)
        .arg("client")
        .args(["-addr", &format!("127.0.0.1:{port}"), "-groups", groups])
        .arg("-ca")
        .arg(&f.cert_pem)
        .env("GODEBUG", godebug)
        .output()
        .unwrap();
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

fn provider(groups: Vec<&'static dyn SupportedKxGroup>) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider { kx_groups: groups, ..aws_lc_rs::default_provider() })
}

fn name(g: &dyn SupportedKxGroup) -> String {
    format!("{:?}", g.name())
}

/// rustls client: validate the certificate, echo one line, report the group.
fn rustls_client(f: &Fixture, port: u16, groups: Vec<&'static dyn SupportedKxGroup>) -> Result<String, String> {
    let mut roots = RootCertStore::empty();
    roots.add(f.cert.clone()).unwrap();
    let cfg = ClientConfig::builder_with_provider(provider(groups))
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut conn = ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap()).unwrap();
    let mut sock = TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    sock.set_read_timeout(Some(TIMEOUT)).unwrap();
    let mut line = String::new();
    {
        let mut tls = rustls::Stream::new(&mut conn, &mut sock);
        tls.write_all(b"ping\n").map_err(|e| e.to_string())?;
        BufReader::new(tls).read_line(&mut line).map_err(|e| e.to_string())?;
    }
    if line != "ping\n" {
        return Err(format!("echo: {line:?}"));
    }
    let group = conn.negotiated_key_exchange_group().map(name).ok_or("no group")?;
    conn.send_close_notify();
    let _ = conn.complete_io(&mut sock);
    Ok(group)
}

/// One-connection rustls server: echo one line, report the group.
fn rustls_server(f: &Fixture, groups: Vec<&'static dyn SupportedKxGroup>) -> (u16, std::thread::JoinHandle<Result<String, String>>) {
    let cfg = ServerConfig::builder_with_provider(provider(groups))
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![f.cert.clone()], PrivateKeyDer::Pkcs8(f.key.clone_key()))
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().map_err(|e| e.to_string())?;
        sock.set_read_timeout(Some(TIMEOUT)).unwrap();
        let mut conn = ServerConnection::new(Arc::new(cfg)).unwrap();
        let mut line = String::new();
        {
            let mut tls = rustls::Stream::new(&mut conn, &mut sock);
            BufReader::new(&mut tls).read_line(&mut line).map_err(|e| e.to_string())?;
            tls.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
        }
        let group = conn.negotiated_key_exchange_group().map(name).ok_or("no group")?;
        conn.send_close_notify();
        let _ = conn.complete_io(&mut sock);
        Ok(group)
    });
    (port, handle)
}

/// Expected outcome of one pairing: the negotiated group, or a failure.
#[derive(Debug, PartialEq)]
enum Want {
    Group(&'static str),
    Fails,
}

struct Row {
    client: String,
    server: String,
    want: Want,
    got: Result<String, String>,
}

impl Row {
    fn ok(&self) -> bool {
        match (&self.want, &self.got) {
            (Want::Group(g), Ok(got)) => got == g,
            (Want::Fails, Err(_)) => true,
            _ => false,
        }
    }
}

#[test]
fn rustls_and_go_negotiate_hybrid_tls() {
    let Some(f) = fixture() else { return };
    let go_version = String::from_utf8(Command::new("go").arg("version").output().unwrap().stdout).unwrap();
    let mut rows = Vec::new();
    let mut row = |client: &str, server: &str, want: Want, got: Result<String, String>| {
        rows.push(Row { client: client.into(), server: server.into(), want, got });
    };

    // rustls client -> Go server.
    for (server_groups, godebug, offers, client_label, want) in [
        (HYBRID, "", vec![X25519MLKEM768], "rustls [X25519MLKEM768]", Want::Group(HYBRID)),
        ("", "", vec![X25519MLKEM768, X25519], "rustls [X25519MLKEM768, X25519]", Want::Group(HYBRID)),
        ("", "", vec![X25519, X25519MLKEM768], "rustls [X25519, X25519MLKEM768]", Want::Group(HYBRID)),
        ("", "tlsmlkem=0", vec![X25519MLKEM768, X25519], "rustls [X25519MLKEM768, X25519]", Want::Group("X25519")),
        ("X25519", "", vec![X25519MLKEM768], "rustls [X25519MLKEM768]", Want::Fails),
    ] {
        let server = go_server(&f, server_groups, godebug);
        let label = match (server_groups, godebug) {
            ("", "") => "Go defaults".to_string(),
            ("", d) => format!("Go defaults, GODEBUG={d}"),
            (g, _) => format!("Go [{g}]"),
        };
        row(client_label, &label, want, rustls_client(&f, server.port, offers));
    }

    // Go client -> rustls server.
    for (offers, godebug, server_groups, client_label, server_label, want) in [
        (HYBRID, "", vec![X25519MLKEM768], "Go [X25519MLKEM768]", "rustls [X25519MLKEM768]", Want::Group(HYBRID)),
        ("", "", vec![X25519MLKEM768, X25519], "Go defaults", "rustls [X25519MLKEM768, X25519]", Want::Group(HYBRID)),
        (
            "",
            "tlsmlkem=0",
            vec![X25519MLKEM768, X25519],
            "Go defaults, GODEBUG=tlsmlkem=0",
            "rustls [X25519MLKEM768, X25519]",
            Want::Group("X25519"),
        ),
        ("X25519", "", vec![X25519MLKEM768], "Go [X25519]", "rustls [X25519MLKEM768]", Want::Fails),
    ] {
        let (port, server) = rustls_server(&f, server_groups);
        let client = go_client(&f, port, offers, godebug);
        let got = match (client, server.join().unwrap()) {
            (Ok(_), Ok(group)) => Ok(group),
            (Err(e), _) | (_, Err(e)) => Err(e),
        };
        row(client_label, server_label, want, got);
    }

    // aegisq probe -> Go server: the probe's own view of the endpoint.
    for (godebug, label, hybrid_accepted, modern) in
        [("", "Go defaults", true, HYBRID), ("tlsmlkem=0", "Go defaults, GODEBUG=tlsmlkem=0", false, "X25519")]
    {
        let server = go_server(&f, "", godebug);
        let obs = probe("localhost", &mut || TcpStream::connect(("127.0.0.1", server.port))).map_err(|e| e.0).unwrap();
        let accepted = |g: &str| obs.groups.iter().any(|(n, v)| n == g && v.is_accepted());
        assert_eq!(accepted(HYBRID), hybrid_accepted, "{label}: {obs:?}");
        assert!(!accepted("SecP256r1MLKEM768"), "Go 1.24 has no SecP256r1MLKEM768: {obs:?}");
        assert!(accepted("X25519") && accepted("secp256r1"), "{obs:?}");
        assert!(obs.tls12.as_ref().unwrap().is_accepted(), "Go accepts TLS 1.2 by default");
        let got = match &obs.modern {
            Some(Ok(hs)) => hs.group.clone().ok_or_else(|| "no group".to_string()),
            Some(Err(e)) => Err(e.why.clone()),
            None => Err("no modern handshake".into()),
        };
        row("aegisq probe (modern client)", label, Want::Group(modern), got);
    }

    println!("\nHybrid TLS 1.3 interoperability: rustls 0.23 (aws-lc-rs) and {}", go_version.trim());
    println!("{:<34} {:<40} {:<16} RESULT", "CLIENT OFFERS", "SERVER ACCEPTS", "EXPECTED");
    for r in &rows {
        let want = match r.want {
            Want::Group(g) => g.to_string(),
            Want::Fails => "no handshake".into(),
        };
        let got = match &r.got {
            Ok(g) => g.clone(),
            Err(e) => format!("failed: {}", e.lines().next().unwrap_or("")),
        };
        println!("{:<34} {:<40} {:<16} {}{}", r.client, r.server, want, got, if r.ok() { "" } else { "   <-- UNEXPECTED" });
    }
    assert!(rows.iter().all(Row::ok), "unexpected interop results (table above)");
}
