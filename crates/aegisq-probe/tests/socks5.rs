//! Proxied targets (workstream 08-05): an in-process SOCKS5 server on
//! 127.0.0.1 (RFC 1928, with optional RFC 1929 username and password)
//! records every byte the probe sends it and relays to in-process TLS, SSH
//! and SMTP STARTTLS servers. Names the proxy resolves come from the
//! server's own table; the probe's resolver hook must never be asked for a
//! proxied target.

use aegisq_core::{AssetKind, Finding};
use aegisq_probe::allow::{AllowList, AllowListError, Target};
use aegisq_probe::{probe, probe_with, Contact, Outcome, ProbeOptions, ProbeResult, ResolvedBy, Resolver};
use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const LOCAL: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

// --- The SOCKS5 server ---------------------------------------------------------

/// What one client sent the proxy, field by field, as raw bytes.
#[derive(Clone, Debug, Default)]
struct Session {
    greeting: Vec<u8>,
    auth: Vec<u8>,
    request: Vec<u8>,
}

#[derive(Clone, Default)]
struct ProxyConfig {
    /// Required RFC 1929 credentials; `None` accepts only "no authentication".
    credentials: Option<(String, String)>,
    /// Names the proxy resolves (ATYP domain), to loopback ports.
    names: HashMap<String, SocketAddr>,
    /// Answer every CONNECT with this non-zero REP code instead.
    refuse: Option<u8>,
}

struct SocksServer {
    port: u16,
    sessions: Arc<Mutex<Vec<Session>>>,
    accepted: Arc<AtomicUsize>,
}

fn read_n(s: &mut TcpStream, n: usize) -> Option<Vec<u8>> {
    let mut b = vec![0u8; n];
    s.read_exact(&mut b).ok()?;
    Some(b)
}

/// Copy bytes one way until either side closes.
fn pipe(mut from: TcpStream, mut to: TcpStream) {
    let mut buf = [0u8; 4096];
    loop {
        match from.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if to.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        }
    }
    let _ = to.shutdown(Shutdown::Write);
}

/// One proxied connection; records what the client sent in `session`.
fn socks_session(mut c: TcpStream, cfg: &ProxyConfig, session: &mut Session) -> Option<()> {
    c.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let head = read_n(&mut c, 2)?;
    let methods = read_n(&mut c, usize::from(head[1]))?;
    session.greeting = [head, methods.clone()].concat();
    match &cfg.credentials {
        Some((user, pass)) if methods.contains(&2) => {
            c.write_all(&[5, 2]).ok()?;
            let h = read_n(&mut c, 2)?;
            let u = read_n(&mut c, usize::from(h[1]))?;
            let pl = read_n(&mut c, 1)?;
            let p = read_n(&mut c, usize::from(pl[0]))?;
            session.auth = [h, u.clone(), pl, p.clone()].concat();
            let ok = u == user.as_bytes() && p == pass.as_bytes();
            c.write_all(&[1, if ok { 0 } else { 1 }]).ok()?;
            if !ok {
                return None;
            }
        }
        None if methods.contains(&0) => c.write_all(&[5, 0]).ok()?,
        _ => {
            c.write_all(&[5, 0xff]).ok()?;
            return None;
        }
    }
    let req = read_n(&mut c, 4)?;
    let (addr, dest) = match req[3] {
        1 => {
            let a = read_n(&mut c, 4)?;
            let ip = IpAddr::from(<[u8; 4]>::try_from(a.as_slice()).ok()?);
            (a, Some(ip))
        }
        4 => {
            let a = read_n(&mut c, 16)?;
            let ip = IpAddr::from(<[u8; 16]>::try_from(a.as_slice()).ok()?);
            (a, Some(ip))
        }
        3 => {
            let n = read_n(&mut c, 1)?;
            let name = read_n(&mut c, usize::from(n[0]))?;
            (([n, name.clone()]).concat(), cfg.names.get(&String::from_utf8_lossy(&name).to_string()).map(|a| a.ip()))
        }
        _ => return None,
    };
    let port_b = read_n(&mut c, 2)?;
    let port = u16::from_be_bytes([port_b[0], port_b[1]]);
    session.request = [req.clone(), addr, port_b].concat();
    let reply = |rep: u8| [5, rep, 0, 1, 127, 0, 0, 1, 0x04, 0x38];
    if let Some(rep) = cfg.refuse {
        c.write_all(&reply(rep)).ok()?;
        return None;
    }
    let up = match dest.map(|ip| TcpStream::connect_timeout(&SocketAddr::new(ip, port), Duration::from_secs(5))) {
        Some(Ok(up)) => up,
        Some(Err(_)) => {
            c.write_all(&reply(5)).ok()?;
            return None;
        }
        None => {
            c.write_all(&reply(4)).ok()?;
            return None;
        }
    };
    c.write_all(&reply(0)).ok()?;
    c.set_read_timeout(None).ok();
    let (c2, up2) = (c.try_clone().ok()?, up.try_clone().ok()?);
    let t = std::thread::spawn(move || pipe(c2, up2));
    pipe(up, c);
    let _ = t.join();
    Some(())
}

fn socks_server(cfg: ProxyConfig) -> SocksServer {
    let l = TcpListener::bind((LOCAL, 0)).unwrap();
    let port = l.local_addr().unwrap().port();
    let sessions: Arc<Mutex<Vec<Session>>> = Arc::default();
    let accepted = Arc::new(AtomicUsize::new(0));
    let (log, count, cfg) = (sessions.clone(), accepted.clone(), Arc::new(cfg));
    std::thread::spawn(move || {
        for c in l.incoming().flatten() {
            count.fetch_add(1, Ordering::SeqCst);
            let (log, cfg) = (log.clone(), cfg.clone());
            std::thread::spawn(move || {
                let mut s = Session::default();
                let _ = socks_session(c, &cfg, &mut s);
                log.lock().unwrap().push(s);
            });
        }
    });
    SocksServer { port, sessions, accepted }
}

impl SocksServer {
    fn sessions(&self) -> Vec<Session> {
        // Sessions are logged when they end; the probe has closed them all.
        for _ in 0..50 {
            if self.sessions.lock().unwrap().len() == self.accepted.load(Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        self.sessions.lock().unwrap().clone()
    }
}

// --- Backends ------------------------------------------------------------------

fn tls_config() -> Arc<ServerConfig> {
    use aws_lc_rs::kx_group::{SECP256R1, X25519, X25519MLKEM768};
    let ck = rcgen::generate_simple_self_signed(vec!["app.segment.test".into()]).unwrap();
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
    let Ok(mut conn) = ServerConnection::new(cfg) else { return };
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

/// A rustls TLS 1.3 server; counts connections.
fn tlsd() -> (u16, Arc<AtomicUsize>) {
    let cfg = tls_config();
    let l = TcpListener::bind((LOCAL, 0)).unwrap();
    let port = l.local_addr().unwrap().port();
    let n = Arc::new(AtomicUsize::new(0));
    let count = n.clone();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            count.fetch_add(1, Ordering::SeqCst);
            let cfg = cfg.clone();
            std::thread::spawn(move || {
                s.set_read_timeout(Some(Duration::from_secs(5))).ok();
                serve_tls(cfg, s);
            });
        }
    });
    (port, n)
}

/// An unencrypted SSH binary packet holding a KEXINIT (RFC 4253 §6, §7.1).
fn kexinit() -> Vec<u8> {
    let mut p = vec![20u8];
    p.extend([1u8; 16]);
    for l in ["mlkem768x25519-sha256,curve25519-sha256", "ssh-ed25519", "aes256-gcm@openssh.com", "aes256-gcm@openssh.com"] {
        p.extend((l.len() as u32).to_be_bytes());
        p.extend(l.as_bytes());
    }
    for l in ["hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""] {
        p.extend((l.len() as u32).to_be_bytes());
        p.extend(l.as_bytes());
    }
    p.push(0);
    p.extend([0u8; 4]);
    let mut pad = 8 - ((p.len() + 5) % 8);
    if pad < 4 {
        pad += 8;
    }
    let mut pkt = ((1 + p.len() + pad) as u32).to_be_bytes().to_vec();
    pkt.push(pad as u8);
    pkt.extend(p);
    pkt.extend(vec![0u8; pad]);
    pkt
}

/// A fake SSH server: banner and KEXINIT, then reads the client's banner.
fn sshd() -> (u16, Arc<AtomicUsize>) {
    let l = TcpListener::bind((LOCAL, 0)).unwrap();
    let port = l.local_addr().unwrap().port();
    let n = Arc::new(AtomicUsize::new(0));
    let count = n.clone();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            count.fetch_add(1, Ordering::SeqCst);
            s.set_read_timeout(Some(Duration::from_secs(5))).ok();
            let mut w = s.try_clone().unwrap();
            let _ = w.write_all(b"SSH-2.0-OpenSSH_9.9 segment\r\n");
            let _ = w.write_all(&kexinit());
            let _ = BufReader::new(s).read_line(&mut String::new());
        }
    });
    (port, n)
}

/// An SMTP server that offers STARTTLS and then speaks TLS; records the
/// plaintext lines of each connection.
fn smtpd() -> (u16, Arc<Mutex<Vec<Vec<u8>>>>) {
    let cfg = tls_config();
    let l = TcpListener::bind((LOCAL, 0)).unwrap();
    let port = l.local_addr().unwrap().port();
    let captured: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let out = captured.clone();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let (cfg, out) = (cfg.clone(), out.clone());
            std::thread::spawn(move || {
                s.set_read_timeout(Some(Duration::from_secs(5))).ok();
                let _ = s.write_all(b"220 mx.segment.test ESMTP\r\n");
                let mut seen = Vec::new();
                let mut line = Vec::new();
                let mut b = [0u8; 1];
                let mut tls = false;
                while let Ok(1) = s.read(&mut b) {
                    line.push(b[0]);
                    if b[0] != b'\n' {
                        continue;
                    }
                    seen.extend_from_slice(&line);
                    let reply: &[u8] = match line.as_slice() {
                        b"EHLO aegisq-probe\r\n" => b"250-mx.segment.test\r\n250 STARTTLS\r\n",
                        b"STARTTLS\r\n" => {
                            tls = true;
                            b"220 go ahead\r\n"
                        }
                        _ => b"500 unrecognised\r\n",
                    };
                    line.clear();
                    let _ = s.write_all(reply);
                    if tls {
                        break;
                    }
                }
                out.lock().unwrap().push(seen);
                if tls {
                    serve_tls(cfg, s);
                }
            });
        }
    });
    (port, captured)
}

// --- Helpers -------------------------------------------------------------------

/// A resolver hook that fails every lookup and counts them: proxied names
/// must never reach it.
fn counting_resolver(calls: Arc<AtomicUsize>) -> Resolver {
    Arc::new(move |_: &str, _: u16| {
        calls.fetch_add(1, Ordering::SeqCst);
        Err(std::io::Error::new(ErrorKind::NotFound, "no local resolution in this test"))
    })
}

fn opts(calls: &Arc<AtomicUsize>) -> ProbeOptions {
    ProbeOptions { timeout: Duration::from_secs(5), resolver: Some(counting_resolver(calls.clone())), ..Default::default() }
}

fn proxy_entry(port: u16, credentials: bool) -> String {
    let mut s = format!("[[proxy]]\nname = \"dmz\"\nprotocol = \"socks5\"\nhost = \"127.0.0.1\"\nport = {port}\n");
    if credentials {
        s.push_str("username_env = \"AEGISQ_SOCKS5_TEST_USER\"\npassword_env = \"AEGISQ_SOCKS5_TEST_PASS\"\n");
    }
    s
}

fn targets(text: &str) -> Vec<Target> {
    AllowList::from_toml(text).unwrap().select(&[]).unwrap()
}

/// A probe and every audit record it produced, attempts included.
fn run(t: &[Target], o: &ProbeOptions) -> (ProbeResult, Vec<Contact>) {
    let mut seen = Vec::new();
    let r = probe_with(t, o, &mut |c| {
        seen.push(c.clone());
        Ok(())
    })
    .unwrap();
    (r, seen)
}

fn summary(fs: &[Finding]) -> (&Finding, &aegisq_core::ProtocolInfo) {
    fs.iter()
        .find_map(|f| match &f.asset {
            AssetKind::Protocol(p) if f.detector == "probe.tls" || f.detector.starts_with("probe.ssh") => Some((f, p)),
            _ => None,
        })
        .expect("a protocol summary")
}

fn connect_ipv4(ip: [u8; 4], port: u16) -> Vec<u8> {
    [&[5, 1, 0, 1][..], &ip, &port.to_be_bytes()].concat()
}

fn connect_domain(name: &str, port: u16) -> Vec<u8> {
    [&[5, 1, 0, 3, name.len() as u8][..], name.as_bytes(), &port.to_be_bytes()].concat()
}

/// Nothing connected to the listener on `port` of 127.0.0.1.
fn untouched(l: &TcpListener, what: &str) {
    l.set_nonblocking(true).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    match l.accept() {
        Err(e) if e.kind() == ErrorKind::WouldBlock => {}
        Ok((_, peer)) => panic!("{what} was contacted (from {peer})"),
        Err(e) => panic!("{what}: {e}"),
    }
}

// --- Tests ---------------------------------------------------------------------

/// A pinned TLS target through the proxy: every connection (eight
/// handshakes, one of them for a certificate of the other kind of key, and
/// the two legacy ClientHellos) is one CONNECT with ATYP IPv4
/// carrying the pin, the hybrid group is negotiated end to end, and every
/// finding records the pin and the proxy.
#[test]
fn a_pinned_tls_target_is_reached_with_atyp_ipv4() {
    let (tls_port, served) = tlsd();
    let socks = socks_server(ProxyConfig::default());
    let calls = Arc::new(AtomicUsize::new(0));
    let t = targets(&format!(
        "{}\n[[target]]\nhost = \"app.segment.test\"\nport = {tls_port}\nprotocol = \"tls\"\naddress = \"127.0.0.1\"\nproxy = \"dmz\"\n",
        proxy_entry(socks.port, false)
    ));
    let (r, seen) = run(&t, &opts(&calls));
    assert_eq!(calls.load(Ordering::SeqCst), 0, "neither the pinned target nor the IP-literal proxy is resolved");
    assert!(r.stats.tls_handshakes > 0, "{:?}", r.warnings);

    let sessions = socks.sessions();
    assert_eq!(sessions.len(), 10, "eight handshakes and two legacy ClientHellos, all through the proxy");
    assert_eq!(served.load(Ordering::SeqCst), 10);
    for s in &sessions {
        assert_eq!(s.greeting, [5, 1, 0], "one method offered: no authentication");
        assert!(s.auth.is_empty());
        assert_eq!(s.request, connect_ipv4([127, 0, 0, 1], tls_port), "ATYP IPv4 with the pinned address");
    }

    let (f, p) = summary(&r.findings);
    assert!(p.pq_offered, "{f:?}");
    assert!(f.evidence.contains("X25519MLKEM768"), "{}", f.evidence);
    for f in &r.findings {
        assert_eq!(f.address.as_deref(), Some("127.0.0.1"), "{f:?}");
        assert_eq!(f.location.path, format!("tls://app.segment.test:{tls_port}"));
        assert!(
            f.notes.iter().any(|n| n.contains("SOCKS5 proxy 'dmz' at 127.0.0.1") && n.contains("connect to 127.0.0.1")),
            "{:?}",
            f.notes
        );
    }
    let c = &r.contacts[0];
    assert_eq!((c.outcome, c.resolved_by, c.address), (Outcome::Ok, Some(ResolvedBy::Pin), Some(LOCAL)));
    assert_eq!((c.proxy.as_deref(), c.proxy_address), (Some("dmz"), Some(LOCAL)));
    assert_eq!(seen[0].outcome, Outcome::Attempt);
    assert_eq!(seen[0].proxy_address, Some(LOCAL));
}

/// An unpinned SSH target: the CONNECT carries the name (ATYP domain), the
/// probe never resolves it, and findings and the audit record say it was
/// resolved by the proxy and carry no address.
#[test]
fn an_unpinned_ssh_target_is_resolved_by_the_proxy() {
    let (ssh_port, served) = sshd();
    let names = HashMap::from([("bastion.segment.test".to_string(), SocketAddr::new(LOCAL, ssh_port))]);
    let socks = socks_server(ProxyConfig { names, ..Default::default() });
    let calls = Arc::new(AtomicUsize::new(0));
    let t = targets(&format!(
        "{}\n[[target]]\nhost = \"bastion.segment.test\"\nport = {ssh_port}\nprotocol = \"ssh\"\nproxy = \"dmz\"\n",
        proxy_entry(socks.port, false)
    ));
    let (r, seen) = run(&t, &opts(&calls));
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    assert_eq!(calls.load(Ordering::SeqCst), 0, "a proxied name is never resolved locally");
    assert_eq!(served.load(Ordering::SeqCst), 1);
    let sessions = socks.sessions();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].greeting, [5, 1, 0]);
    assert_eq!(sessions[0].request, connect_domain("bastion.segment.test", ssh_port), "ATYP domain with the allow-listed name");

    let (_, p) = summary(&r.findings);
    assert!(p.pq_offered && p.classical_offered);
    for f in &r.findings {
        assert_eq!(f.address, None, "the proxy resolved the name: {f:?}");
        assert!(f.notes.iter().any(|n| n.contains("resolved by the proxy") && n.contains("'dmz'")), "{:?}", f.notes);
    }
    for c in [&seen[0], &r.contacts[0]] {
        assert_eq!((c.address, c.resolved_by, c.proxy.as_deref()), (None, Some(ResolvedBy::Proxy), Some("dmz")), "{c:?}");
        assert_eq!(c.proxy_address, Some(LOCAL));
    }
    assert_eq!(seen.iter().map(|c| c.outcome).collect::<Vec<_>>(), [Outcome::Attempt, Outcome::Ok]);
}

/// An SMTP STARTTLS target through a proxy that requires username and
/// password: the RFC 1929 request carries the values of the named variables,
/// the plaintext SMTP exchange and the TLS handshakes run through the
/// tunnel, and the credential values appear in no warning, finding or audit
/// record (the CLI test probe_socks5.rs checks every report format).
#[test]
fn smtp_starttls_through_an_authenticating_proxy() {
    const USER: &str = "svc-probe-7f3a";
    const PASS: &str = "Pw-9c1e-not-for-reports";
    std::env::set_var("AEGISQ_SOCKS5_TEST_USER", USER);
    std::env::set_var("AEGISQ_SOCKS5_TEST_PASS", PASS);
    let (smtp_port, plaintext) = smtpd();
    let socks = socks_server(ProxyConfig { credentials: Some((USER.into(), PASS.into())), ..Default::default() });
    let calls = Arc::new(AtomicUsize::new(0));
    let t = targets(&format!(
        "{}\n[[target]]\nhost = \"127.0.0.1\"\nport = {smtp_port}\nprotocol = \"smtp-starttls\"\nproxy = \"dmz\"\n",
        proxy_entry(socks.port, true)
    ));
    let (r, seen) = run(&t, &opts(&calls));
    assert_eq!(r.contacts[0].outcome, Outcome::Ok, "{:?}", r.warnings);
    assert_eq!(r.contacts[0].resolved_by, Some(ResolvedBy::Literal));
    assert!(r.findings.iter().any(|f| f.evidence.contains("X25519MLKEM768")), "{:?}", r.findings);

    let sessions = socks.sessions();
    assert_eq!(sessions.len(), 8, "the eight TLS handshakes, each after its STARTTLS exchange");
    let auth = [&[1, USER.len() as u8][..], USER.as_bytes(), &[PASS.len() as u8], PASS.as_bytes()].concat();
    for s in &sessions {
        assert_eq!(s.greeting, [5, 1, 2], "one method offered: username and password");
        assert_eq!(s.auth, auth);
        assert_eq!(s.request, connect_ipv4([127, 0, 0, 1], smtp_port), "an IP host is sent as ATYP IPv4");
    }
    for p in plaintext.lock().unwrap().iter() {
        assert_eq!(p, b"EHLO aegisq-probe\r\nSTARTTLS\r\n");
    }

    let text = format!("{:?}{:?}{:?}{:?}", r.warnings, r.findings, seen, r.contacts);
    for secret in [USER, PASS, "AEGISQ_SOCKS5_TEST"] {
        assert!(!text.contains(secret), "{secret} reached the output");
    }
}

/// Credentials the proxy rejects, a CONNECT the proxy refuses, and a proxy
/// that is not listening are each reported against the target, naming the
/// proxy, with the outcome `unreachable` and no finding.
#[test]
fn proxy_refusals_are_unreachable_targets() {
    const PASS: &str = "Wrong-Pass-4d2e";
    std::env::set_var("AEGISQ_SOCKS5_REFUSE_USER", "svc");
    std::env::set_var("AEGISQ_SOCKS5_REFUSE_PASS", PASS);
    let (ssh_port, served) = sshd();
    let picky = socks_server(ProxyConfig { credentials: Some(("svc".into(), "right".into())), ..Default::default() });
    let strict = socks_server(ProxyConfig { refuse: Some(2), ..Default::default() });
    let closed = TcpListener::bind((LOCAL, 0)).unwrap().local_addr().unwrap().port();
    let text = format!(
        "[[proxy]]\nname = \"picky\"\nprotocol = \"socks5\"\nhost = \"127.0.0.1\"\nport = {}\n\
         username_env = \"AEGISQ_SOCKS5_REFUSE_USER\"\npassword_env = \"AEGISQ_SOCKS5_REFUSE_PASS\"\n\n\
         [[proxy]]\nname = \"strict\"\nprotocol = \"socks5\"\nhost = \"127.0.0.1\"\nport = {}\n\n\
         [[proxy]]\nname = \"gone\"\nprotocol = \"socks5\"\nhost = \"127.0.0.1\"\nport = {closed}\n\n\
         [[target]]\nhost = \"a.segment.test\"\nport = {ssh_port}\nprotocol = \"ssh\"\nproxy = \"picky\"\n\n\
         [[target]]\nhost = \"b.segment.test\"\nport = {ssh_port}\nprotocol = \"tls\"\nproxy = \"strict\"\n\n\
         [[target]]\nhost = \"c.segment.test\"\nport = {ssh_port}\nprotocol = \"ssh\"\nproxy = \"gone\"\n",
        picky.port, strict.port
    );
    let calls = Arc::new(AtomicUsize::new(0));
    let r = probe(&targets(&text), &opts(&calls));
    assert!(r.findings.is_empty());
    assert_eq!(served.load(Ordering::SeqCst), 0);
    assert!(r.contacts.iter().all(|c| c.outcome == Outcome::Unreachable), "{:?}", r.contacts);
    assert_eq!(r.warnings.len(), 3, "{:?}", r.warnings);
    assert!(r.warnings[0].contains("resolved by proxy 'picky'") && r.warnings[0].contains("username and password were rejected"));
    assert!(r.warnings[1].contains("proxy 'strict'") && r.warnings[1].contains("connection not allowed by ruleset"));
    assert!(r.warnings[2].contains("proxy 'gone'") && r.warnings[2].contains("could not connect"));
    assert_eq!(strict.sessions().len(), 1, "a refused TLS target is not retried");
    let all = format!("{:?}{:?}", r.warnings, r.contacts);
    assert!(!all.contains(PASS), "{all}");
}

/// When a credential variable is unset, the target is skipped before
/// anything is sent: the proxy receives zero bytes, and the warning names
/// neither the variable nor a value.
#[test]
fn unset_credential_variables_contact_nothing() {
    let proxy = TcpListener::bind((LOCAL, 0)).unwrap();
    let port = proxy.local_addr().unwrap().port();
    let text = format!(
        "[[proxy]]\nname = \"dmz\"\nprotocol = \"socks5\"\nhost = \"127.0.0.1\"\nport = {port}\n\
         username_env = \"AEGISQ_SOCKS5_UNSET_USER\"\npassword_env = \"AEGISQ_SOCKS5_UNSET_PASS\"\n\n\
         [[target]]\nhost = \"a.segment.test\"\nport = 22\nprotocol = \"ssh\"\nproxy = \"dmz\"\n"
    );
    let calls = Arc::new(AtomicUsize::new(0));
    let (r, seen) = run(&targets(&text), &opts(&calls));
    assert_eq!(seen.len(), 1, "no attempt record: nothing is contacted");
    assert_eq!(r.contacts[0].outcome, Outcome::Skipped);
    assert_eq!(r.contacts[0].proxy_address, None);
    assert!(r.warnings[0].contains("the variable named by username_env is not set"), "{:?}", r.warnings);
    assert!(!format!("{:?}{:?}", r.warnings, r.contacts).contains("AEGISQ_SOCKS5_UNSET"));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    untouched(&proxy, "the proxy");
}

/// The target is checked against the allow-list before any byte goes to the
/// proxy: a request for an endpoint that is not an entry is refused by
/// `select`, so nothing is probed (the CLI exits 2; probe_socks5.rs).
#[test]
fn an_unlisted_target_sends_nothing_to_the_proxy() {
    let proxy = TcpListener::bind((LOCAL, 0)).unwrap();
    let port = proxy.local_addr().unwrap().port();
    let list = AllowList::from_toml(&format!(
        "{}\n[[target]]\nhost = \"listed.segment.test\"\nport = 443\nprotocol = \"tls\"\nproxy = \"dmz\"\n",
        proxy_entry(port, false)
    ))
    .unwrap();
    for request in ["tls://unlisted.segment.test:443", "listed.segment.test:8443", "ssh://listed.segment.test:443"] {
        assert!(matches!(list.select(&[request.into()]), Err(AllowListError::NotAllowed(_))), "{request}");
    }
    untouched(&proxy, "the proxy");
}

/// The proxy itself is contacted at one address: a proxy named by host name
/// is resolved once per target through the probe's resolver, and only its
/// first address is used; the proxied target's name is not resolved.
#[test]
fn a_named_proxy_is_contacted_at_its_first_address_only() {
    let (ssh_port, _) = sshd();
    let names = HashMap::from([("inner.segment.test".to_string(), SocketAddr::new(LOCAL, ssh_port))]);
    let socks = socks_server(ProxyConfig { names, ..Default::default() });
    // Nothing listens on 127.0.0.2 at the proxy's port, unless something
    // else on this host does; the second address must not be used anyway.
    let asked: Arc<Mutex<Vec<String>>> = Arc::default();
    let log = asked.clone();
    let resolver: Resolver = Arc::new(move |host: &str, port: u16| {
        log.lock().unwrap().push(host.to_string());
        Ok(vec![SocketAddr::new(LOCAL, port), SocketAddr::from(([127, 0, 0, 2], port))])
    });
    let t = targets(&format!(
        "[[proxy]]\nname = \"dmz\"\nprotocol = \"socks5\"\nhost = \"socks.segment.test\"\nport = {}\n\n\
         [[target]]\nhost = \"inner.segment.test\"\nport = {ssh_port}\nprotocol = \"ssh\"\nproxy = \"dmz\"\n",
        socks.port
    ));
    let r = probe(&t, &ProbeOptions { timeout: Duration::from_secs(5), resolver: Some(resolver), ..Default::default() });
    assert_eq!(r.contacts[0].outcome, Outcome::Ok, "{:?}", r.warnings);
    assert_eq!(*asked.lock().unwrap(), ["socks.segment.test"], "only the proxy's name is resolved, once");
    assert_eq!(r.contacts[0].proxy_address, Some(LOCAL));
    assert_eq!(socks.sessions().len(), 1);
}
