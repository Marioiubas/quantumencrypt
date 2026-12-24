//! Hybrid TLS 1.3 interoperability: rustls (aws-lc-rs) against OpenSSL 3.5.
//!
//! Runs the pinned OpenSSL 3.5 build (cargo xtask openssl-build, pinned in
//! tools/interop/PINS.toml) as `s_server` and `s_client` on loopback with a
//! fresh certificate, against rustls in the other role. Clients validate the
//! certificate and exchange one line of application data (`s_server -rev`
//! answers it reversed). The negotiated group is read on the rustls side of
//! every connection.
//!
//! Matrix: X25519MLKEM768, SecP256r1MLKEM768 and the classical X25519 and
//! P-256 controls, in both directions; default-settings rows; mismatched
//! groups that must fail (negative controls); and `aegisq probe` against
//! `s_server -groups SecP256r1MLKEM768` and against OpenSSL's defaults.
//! SecP384r1MLKEM1024 is not tested: rustls with aws-lc-rs does not ship it.
//!
//! The binary is `AEGISQ_OPENSSL35` (`<prefix>/bin/openssl`). It runs with a
//! cleared environment and explicit PATH, LD_LIBRARY_PATH, OPENSSL_CONF and
//! OPENSSL_MODULES under its prefix, and the test first checks that it
//! reports exactly the version pinned in PINS.toml, so a system OpenSSL can
//! never stand in for it. Skipped when `AEGISQ_OPENSSL35` is unset, unless
//! `AEGISQ_REQUIRE_OPENSSL35=1` (the CI interop-openssl35 job sets it).

use aegisq_probe::tls::{group_name, probe};
use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1, SECP256R1MLKEM768, X25519, X25519MLKEM768};
use rustls::crypto::{aws_lc_rs, CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::version::TLS13;
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(10);
const X25519MLKEM768_NAME: &str = "X25519MLKEM768";
const SECP256R1MLKEM768_NAME: &str = "SecP256r1MLKEM768";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The `version` pinned in the `[openssl]` table of tools/interop/PINS.toml.
fn pinned_version() -> String {
    let pins = std::fs::read_to_string(repo_root().join("tools/interop/PINS.toml")).unwrap();
    let mut in_table = false;
    for line in pins.lines().map(str::trim) {
        if line.starts_with('[') {
            in_table = line == "[openssl]";
        } else if let Some(v) = line.strip_prefix("version").map(str::trim_start).and_then(|r| r.strip_prefix('=')) {
            if in_table {
                return v.trim().trim_matches('"').to_string();
            }
        }
    }
    panic!("no [openssl] version in tools/interop/PINS.toml");
}

/// Whether to run, skip, or fail, from `AEGISQ_OPENSSL35` and
/// `AEGISQ_REQUIRE_OPENSSL35=1`.
fn gate(var: Option<OsString>, required: bool) -> Result<Option<PathBuf>, String> {
    match var.filter(|v| !v.is_empty()) {
        Some(v) => Ok(Some(PathBuf::from(v))),
        None if required => {
            Err("AEGISQ_REQUIRE_OPENSSL35=1 but AEGISQ_OPENSSL35 is not set (build it with cargo xtask openssl-build)".into())
        }
        None => Ok(None),
    }
}

/// Why `openssl version` output is not the pinned build, or `None` if it is.
/// OpenSSL 3 prints the binary's version and then, as "(Library: ...)", the
/// version of the libcrypto it loaded; both must be the pin.
fn version_problem(reported: &str, pinned: &str) -> Option<String> {
    let reported = reported.trim();
    let want = format!("OpenSSL {pinned} ");
    if !reported.starts_with(&want) {
        return Some(format!("reports {reported:?}, expected OpenSSL {pinned}"));
    }
    if let Some((_, library)) = reported.split_once("(Library: ") {
        if !library.starts_with(&want) {
            return Some(format!("loads another library: {reported:?}"));
        }
    }
    None
}

#[test]
fn gate_skips_only_when_not_required() {
    assert_eq!(gate(None, false), Ok(None));
    assert_eq!(gate(Some("".into()), false), Ok(None));
    assert!(gate(None, true).is_err());
    assert!(gate(Some("".into()), true).is_err());
    assert_eq!(gate(Some("/x/bin/openssl".into()), true), Ok(Some("/x/bin/openssl".into())));
}

#[test]
fn version_check_rejects_anything_but_the_pin() {
    let pin = pinned_version();
    assert!(pin.starts_with("3.5."), "PINS.toml pins {pin}, not an OpenSSL 3.5.x release");
    assert_eq!(version_problem(&format!("OpenSSL {pin} 1 Dec 2026\n"), &pin), None);
    assert_eq!(version_problem(&format!("OpenSSL {pin} 1 Dec 2026 (Library: OpenSSL {pin} 1 Dec 2026)\n"), &pin), None);
    // Negative controls: the system OpenSSL, another 3.5 patch release, a
    // version that only shares a prefix, and a mismatched shared library.
    for bad in [
        "OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)".to_string(),
        "OpenSSL 3.0.13 30 Jan 2024".to_string(),
        "OpenSSL 3.5.0 8 Apr 2025".to_string(),
        format!("OpenSSL {pin}0 1 Dec 2026"),
        format!("OpenSSL {pin} 1 Dec 2026 (Library: OpenSSL 3.0.13 30 Jan 2024)"),
        format!("LibreSSL {pin}"),
        String::new(),
    ] {
        assert!(version_problem(&bad, &pin).is_some(), "accepted {bad:?}");
    }
}

/// The pinned OpenSSL, run with an environment that names only its prefix.
struct OpenSsl {
    bin: PathBuf,
    prefix: PathBuf,
    version: String,
}

impl OpenSsl {
    fn command(&self) -> Command {
        let mut cmd = Command::new(&self.bin);
        cmd.env_clear()
            .env("PATH", self.prefix.join("bin"))
            .env("LD_LIBRARY_PATH", self.prefix.join("lib"))
            .env("OPENSSL_CONF", self.prefix.join("ssl/openssl.cnf"))
            .env("OPENSSL_MODULES", self.prefix.join("lib/ossl-modules"));
        cmd
    }

    fn output(&self, args: &[&str]) -> String {
        let out = self.command().args(args).output().unwrap_or_else(|e| panic!("run {}: {e}", self.bin.display()));
        assert!(out.status.success(), "openssl {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}

/// The checked OpenSSL build, or `None` (skip).
fn openssl() -> Option<OpenSsl> {
    let required = std::env::var("AEGISQ_REQUIRE_OPENSSL35").is_ok_and(|v| v == "1");
    let bin = match gate(std::env::var_os("AEGISQ_OPENSSL35"), required) {
        Ok(Some(bin)) => bin,
        Ok(None) => {
            eprintln!("skipping OpenSSL 3.5 interop: AEGISQ_OPENSSL35 is not set (cargo xtask openssl-build builds it)");
            return None;
        }
        Err(e) => panic!("{e}"),
    };
    // Set but wrong is a configuration error, never a skip.
    let bin = bin.canonicalize().unwrap_or_else(|e| panic!("AEGISQ_OPENSSL35={}: {e}", bin.display()));
    let prefix = bin.parent().and_then(Path::parent).expect("AEGISQ_OPENSSL35 is <prefix>/bin/openssl").to_path_buf();
    let mut ssl = OpenSsl { bin, prefix, version: String::new() };
    let pin = pinned_version();
    let reported = ssl.output(&["version"]);
    if let Some(problem) = version_problem(&reported, &pin) {
        panic!("{}: {problem}", ssl.bin.display());
    }
    // The configuration directory is the prefix's own, not the system's.
    let dir = ssl.output(&["version", "-d"]);
    let dir = dir.trim().strip_prefix("OPENSSLDIR: ").map(|d| d.trim_matches('"')).unwrap_or("");
    let dir = Path::new(dir).canonicalize().unwrap_or_else(|e| panic!("OPENSSLDIR {dir:?}: {e}"));
    assert_eq!(dir, ssl.prefix.join("ssl"), "{} uses another OPENSSLDIR", ssl.bin.display());
    ssl.version = reported.trim().to_string();
    Some(ssl)
}

struct Fixture {
    dir: tempfile::TempDir,
    ssl: OpenSsl,
    cert_pem: PathBuf,
    key_pem: PathBuf,
    /// Another self-signed certificate, which did not issue `cert_pem`.
    other_ca_pem: PathBuf,
    cert: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
}

/// A throwaway self-signed certificate for this test run only.
fn fixture() -> Option<Fixture> {
    let ssl = openssl()?;
    let dir = tempfile::tempdir().unwrap();
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let (cert_pem, key_pem) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
    std::fs::write(&cert_pem, ck.cert.pem()).unwrap();
    std::fs::write(&key_pem, ck.key_pair.serialize_pem()).unwrap();
    let other_ca_pem = dir.path().join("other-ca.pem");
    std::fs::write(&other_ca_pem, rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap().cert.pem()).unwrap();
    Some(Fixture {
        ssl,
        cert_pem,
        key_pem,
        other_ca_pem,
        cert: CertificateDer::from(ck.cert.der().to_vec()),
        key: PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der()),
        dir,
    })
}

/// A running `openssl s_server -rev` on loopback; killed when dropped.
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

/// `groups` is an OpenSSL group list, or `None` for OpenSSL's defaults.
fn s_server(f: &Fixture, groups: Option<&str>, tls13_only: bool) -> SServer {
    let log = f.dir.path().join(format!("s_server-{}.log", groups.unwrap_or("defaults")));
    let mut cmd = f.ssl.command();
    cmd.args(["s_server", "-accept", "127.0.0.1:0", "-rev"]).arg("-cert").arg(&f.cert_pem).arg("-key").arg(&f.key_pem);
    if let Some(g) = groups {
        cmd.args(["-groups", g]);
    }
    if tls13_only {
        cmd.arg("-tls1_3");
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(std::fs::File::create(&log).unwrap())
        .spawn()
        .unwrap_or_else(|e| panic!("start s_server: {e}"));
    // s_server prints "ACCEPT 127.0.0.1:PORT" on stdout once it listens.
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut port = None;
    let mut line = String::new();
    while port.is_none() {
        line.clear();
        if out.read_line(&mut line).unwrap() == 0 {
            let _ = child.wait();
            panic!("s_server exited before listening: {}", std::fs::read_to_string(&log).unwrap_or_default());
        }
        port = line.strip_prefix("ACCEPT ").and_then(|a| a.trim().rsplit(':').next()).and_then(|p| p.parse().ok());
    }
    // Keep draining stdout so the server never blocks on a full pipe.
    std::thread::spawn(move || std::io::copy(&mut out, &mut std::io::sink()));
    SServer { child, port: port.unwrap() }
}

/// `openssl s_client`: validate the certificate against `ca`, send one line,
/// expect it echoed by the rustls server, and finish when the server closes.
fn s_client_with_ca(f: &Fixture, port: u16, groups: Option<&str>, ca: &Path) -> Result<(), String> {
    let mut cmd = f.ssl.command();
    cmd.args(["s_client", "-connect", &format!("127.0.0.1:{port}"), "-servername", "localhost", "-tls1_3"])
        .args(["-verify_return_error", "-verify_hostname", "localhost", "-quiet", "-CAfile"])
        .arg(ca);
    if let Some(g) = groups {
        cmd.args(["-groups", g]);
    }
    let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    child.stdin.take().unwrap().write_all(b"ping\n").unwrap();
    let deadline = Instant::now() + TIMEOUT;
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err("s_client timed out".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    if out.status.success() && stdout.lines().any(|l| l == "ping") {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        Err(format!("s_client {}: {}", out.status, stderr.lines().find(|l| l.contains("error")).unwrap_or(stderr.trim())))
    }
}

fn s_client(f: &Fixture, port: u16, groups: Option<&str>) -> Result<(), String> {
    s_client_with_ca(f, port, groups, &f.cert_pem)
}

fn provider(groups: Vec<&'static dyn SupportedKxGroup>) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider { kx_groups: groups, ..aws_lc_rs::default_provider() })
}

/// rustls client: validate the certificate, send "ping", expect "gnip" from
/// `s_server -rev`, report the group.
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
    if line.trim_end() != "gnip" {
        return Err(format!("echo: {line:?}"));
    }
    let group = conn.negotiated_key_exchange_group().map(group_name).ok_or("no group")?;
    conn.send_close_notify();
    let _ = conn.complete_io(&mut sock);
    Ok(group)
}

/// One-connection rustls server: echo one line, close, report the group.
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
        let group = conn.negotiated_key_exchange_group().map(group_name).ok_or("no group")?;
        conn.send_close_notify();
        let _ = conn.complete_io(&mut sock);
        // Let s_client see the close before the socket goes away.
        let _ = sock.read(&mut [0u8; 1]);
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

/// rustls and OpenSSL group names for one group of the matrix.
struct Cell {
    openssl: &'static str,
    rustls: &'static dyn SupportedKxGroup,
    want: &'static str,
}

const fn cell(openssl: &'static str, rustls: &'static dyn SupportedKxGroup, want: &'static str) -> Cell {
    Cell { openssl, rustls, want }
}

#[test]
fn rustls_and_openssl35_negotiate_hybrid_tls() {
    let Some(f) = fixture() else { return };
    let mut rows = Vec::new();
    let mut row = |client: String, server: String, want: Want, got: Result<String, String>| {
        rows.push(Row { client, server, want, got });
    };
    let matrix = [
        cell(X25519MLKEM768_NAME, X25519MLKEM768, X25519MLKEM768_NAME),
        cell(SECP256R1MLKEM768_NAME, SECP256R1MLKEM768, SECP256R1MLKEM768_NAME),
        // Classical-only controls.
        cell("X25519", X25519, "X25519"),
        cell("P-256", SECP256R1, "secp256r1"),
    ];

    // rustls client -> s_server, one group on each side.
    for c in &matrix {
        let server = s_server(&f, Some(c.openssl), true);
        let got = rustls_client(&f, server.port, vec![c.rustls]);
        row(format!("rustls [{}]", group_name(c.rustls)), format!("s_server -groups {}", c.openssl), Want::Group(c.want), got);
    }
    // s_client -> rustls server, one group on each side.
    for c in &matrix {
        let (port, server) = rustls_server(&f, vec![c.rustls]);
        let client = s_client(&f, port, Some(c.openssl));
        let got = match (client, server.join().unwrap()) {
            (Ok(()), Ok(group)) => Ok(group),
            (Err(e), _) | (_, Err(e)) => Err(e),
        };
        row(format!("s_client -groups {}", c.openssl), format!("rustls [{}]", group_name(c.rustls)), Want::Group(c.want), got);
    }

    // Each side's defaults with a PQ-capable peer.
    let modern = || vec![X25519MLKEM768, X25519, SECP256R1];
    let server = s_server(&f, None, true);
    row(
        "rustls [X25519MLKEM768, X25519, secp256r1]".into(),
        "s_server defaults".into(),
        Want::Group(X25519MLKEM768_NAME),
        rustls_client(&f, server.port, modern()),
    );
    drop(server);
    let (port, server) = rustls_server(&f, modern());
    let got = match (s_client(&f, port, None), server.join().unwrap()) {
        (Ok(()), Ok(group)) => Ok(group),
        (Err(e), _) | (_, Err(e)) => Err(e),
    };
    row("s_client defaults".into(), "rustls [X25519MLKEM768, X25519, secp256r1]".into(), Want::Group(X25519MLKEM768_NAME), got);

    // Negative controls: no group in common, so no handshake.
    for (offer, accept) in [(X25519MLKEM768, "X25519"), (SECP256R1MLKEM768, X25519MLKEM768_NAME), (X25519, SECP256R1MLKEM768_NAME)] {
        let server = s_server(&f, Some(accept), true);
        row(
            format!("rustls [{}]", group_name(offer)),
            format!("s_server -groups {accept}"),
            Want::Fails,
            rustls_client(&f, server.port, vec![offer]),
        );
    }
    for (offer, accept) in [("X25519", X25519MLKEM768), (X25519MLKEM768_NAME, SECP256R1MLKEM768)] {
        let (port, server) = rustls_server(&f, vec![accept]);
        let client = s_client(&f, port, Some(offer));
        let got = match (client, server.join().unwrap()) {
            (Ok(()), Ok(group)) => Ok(group),
            (Err(e), _) | (_, Err(e)) => Err(e),
        };
        row(format!("s_client -groups {offer}"), format!("rustls [{}]", group_name(accept)), Want::Fails, got);
    }
    // Negative control for certificate validation: the hybrid group matches,
    // but s_client trusts another CA, so it must abort the handshake.
    {
        let (port, server) = rustls_server(&f, vec![X25519MLKEM768]);
        let client = s_client_with_ca(&f, port, Some(X25519MLKEM768_NAME), &f.other_ca_pem);
        let got = match (client, server.join().unwrap()) {
            (Ok(()), Ok(group)) => Ok(group),
            (Err(e), _) | (_, Err(e)) => Err(e),
        };
        row(format!("s_client -groups {X25519MLKEM768_NAME}, other CA"), "rustls [X25519MLKEM768]".into(), Want::Fails, got);
    }

    // aegisq probe -> s_server: the probe's own view of the endpoint.
    {
        let server = s_server(&f, Some(SECP256R1MLKEM768_NAME), false);
        let obs = probe("localhost", &mut || TcpStream::connect(("127.0.0.1", server.port))).map_err(|e| e.0).unwrap();
        let accepted: Vec<&str> = obs.groups.iter().filter(|(_, v)| v.is_accepted()).map(|(n, _)| n.as_str()).collect();
        assert!(matches!(obs.modern, Some(Err(_))), "the modern client offers no SecP256r1MLKEM768: {obs:?}");
        assert!(!obs.tls12.as_ref().unwrap().is_accepted(), "no classical group is enabled for TLS 1.2: {obs:?}");
        row(
            "aegisq probe (one group at a time)".into(),
            format!("s_server -groups {SECP256R1MLKEM768_NAME}"),
            Want::Group(SECP256R1MLKEM768_NAME),
            Ok(accepted.join(", ")),
        );
    }
    {
        let server = s_server(&f, None, false);
        let obs = probe("localhost", &mut || TcpStream::connect(("127.0.0.1", server.port))).map_err(|e| e.0).unwrap();
        let accepted = |g: &str| obs.groups.iter().any(|(n, v)| n == g && v.is_accepted());
        for g in [X25519MLKEM768_NAME, "X25519", "secp256r1", "secp384r1"] {
            assert!(accepted(g), "OpenSSL 3.5 accepts {g} by default: {obs:?}");
        }
        // OpenSSL 3.5 implements SecP256r1MLKEM768 but leaves it out of its
        // default group list; it must be enabled with -groups.
        assert!(!accepted(SECP256R1MLKEM768_NAME), "OpenSSL 3.5 does not enable SecP256r1MLKEM768 by default: {obs:?}");
        assert!(obs.tls12.as_ref().unwrap().is_accepted(), "OpenSSL accepts TLS 1.2 by default: {obs:?}");
        let got = match &obs.modern {
            Some(Ok(hs)) => hs.group.clone().ok_or_else(|| "no group".to_string()),
            Some(Err(e)) => Err(e.why.clone()),
            None => Err("no modern handshake".into()),
        };
        row("aegisq probe (modern client)".into(), "s_server defaults".into(), Want::Group(X25519MLKEM768_NAME), got);
    }

    println!("\nHybrid TLS 1.3 interoperability: rustls 0.23 (aws-lc-rs) and {}", f.ssl.version);
    println!("{:<44} {:<44} {:<18} RESULT", "CLIENT OFFERS", "SERVER ACCEPTS", "EXPECTED");
    for r in &rows {
        let want = match r.want {
            Want::Group(g) => g.to_string(),
            Want::Fails => "no handshake".into(),
        };
        let got = match &r.got {
            Ok(g) => g.clone(),
            Err(e) => format!("failed: {}", e.lines().next().unwrap_or("")),
        };
        println!("{:<44} {:<44} {:<18} {}{}", r.client, r.server, want, got, if r.ok() { "" } else { "   <-- UNEXPECTED" });
    }
    assert!(rows.iter().all(Row::ok), "unexpected interop results (table above)");
}
