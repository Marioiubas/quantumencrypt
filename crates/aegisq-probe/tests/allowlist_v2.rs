//! Allow-list v2 (docs/ALLOWLIST.md): one address per target, the address
//! pin, the address recorded in every finding, proxy entries, the new
//! protocol values, and compatibility with allow-lists written for 0.4.0.
//!
//! The loopback tests use 127.0.0.1 and 127.0.0.2, which Linux routes to the
//! loopback interface without configuration.

use aegisq_probe::allow::{AllowList, AllowListError, Protocol, Target};
use aegisq_probe::{probe, probe_with, Contact, Outcome, ProbeOptions, ResolvedBy, Resolver};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

const A: [u8; 4] = [127, 0, 0, 1];
const B: [u8; 4] = [127, 0, 0, 2];

fn ip(o: [u8; 4]) -> IpAddr {
    IpAddr::from(o)
}

/// Two loopback listeners on the same port: the first on 127.0.0.1, the
/// second on 127.0.0.2. Either may be left unbound (connections to it are
/// refused). Retries a few ports in case 127.0.0.2:port is taken.
fn pair(bind_a: bool, bind_b: bool) -> (u16, Option<TcpListener>, Option<TcpListener>) {
    for _ in 0..20 {
        let probe_port = TcpListener::bind(SocketAddr::from((A, 0))).unwrap();
        let port = probe_port.local_addr().unwrap().port();
        let b = if bind_b {
            match TcpListener::bind(SocketAddr::from((B, port))) {
                Ok(l) => Some(l),
                Err(_) => continue,
            }
        } else {
            // Leave nothing listening on 127.0.0.2:port.
            if TcpListener::bind(SocketAddr::from((B, port))).is_err() {
                continue;
            }
            None
        };
        let a = if bind_a { Some(probe_port) } else { None };
        return (port, a, b);
    }
    panic!("no free port pair on 127.0.0.1 and 127.0.0.2");
}

/// A resolver hook that answers `name` with the given addresses (in order),
/// counts its calls, and fails for every other name.
fn resolver(name: &'static str, addrs: Vec<IpAddr>, calls: Arc<AtomicUsize>) -> Resolver {
    Arc::new(move |host: &str, port: u16| {
        calls.fetch_add(1, Ordering::SeqCst);
        if host == name {
            Ok(addrs.iter().map(|ip| SocketAddr::new(*ip, port)).collect())
        } else {
            Err(std::io::Error::new(ErrorKind::NotFound, "unknown test name"))
        }
    })
}

fn opts(r: Resolver) -> ProbeOptions {
    ProbeOptions { timeout: Duration::from_secs(5), resolver: Some(r), ..Default::default() }
}

/// Assert that a listener has no pending connection: nothing connected to it,
/// so it received zero bytes.
fn untouched(l: &TcpListener, what: &str) {
    l.set_nonblocking(true).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    match l.accept() {
        Err(e) if e.kind() == ErrorKind::WouldBlock => {}
        Ok((_, peer)) => panic!("{what} was contacted (from {peer})"),
        Err(e) => panic!("{what}: {e}"),
    }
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

/// Serve a fake SSH server on `l`, counting the connections it accepts.
fn sshd(l: TcpListener) -> Arc<AtomicUsize> {
    let n = Arc::new(AtomicUsize::new(0));
    let count = n.clone();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            count.fetch_add(1, Ordering::SeqCst);
            s.set_read_timeout(Some(Duration::from_secs(5))).ok();
            let mut w = s.try_clone().unwrap();
            let _ = w.write_all(b"SSH-2.0-OpenSSH_9.9 fake\r\n");
            let _ = w.write_all(&kexinit());
            let _ = BufReader::new(s).read_line(&mut String::new());
        }
    });
    n
}

/// Serve TLS 1.3 and 1.2 with rustls defaults on `l`, counting connections.
fn tlsd(l: TcpListener) -> Arc<AtomicUsize> {
    let ck = rcgen::generate_simple_self_signed(vec!["multi.test".into()]).unwrap();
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
    let n = Arc::new(AtomicUsize::new(0));
    let count = n.clone();
    std::thread::spawn(move || {
        for sock in l.incoming() {
            let Ok(mut sock) = sock else { continue };
            count.fetch_add(1, Ordering::SeqCst);
            let cfg = cfg.clone();
            std::thread::spawn(move || {
                sock.set_read_timeout(Some(Duration::from_secs(5))).ok();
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
            });
        }
    });
    n
}

fn list(entries: &str) -> Vec<Target> {
    AllowList::from_toml(entries).unwrap().select(&[]).unwrap()
}

// --- One address per target ------------------------------------------------

/// The regression this workstream exists for: before 0.8 the probe tried
/// every resolved address until one accepted. The first address refuses, the
/// second listens; the second must receive nothing.
#[test]
fn a_refused_first_address_is_not_followed_by_the_second() {
    for proto in ["ssh", "tls"] {
        let (port, _, b) = pair(false, true);
        let b = b.unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let targets = list(&format!("[[target]]\nhost = \"multi.test\"\nport = {port}\nprotocol = \"{proto}\"\n"));
        let r = probe(&targets, &opts(resolver("multi.test", vec![ip(A), ip(B)], calls.clone())));
        assert_eq!(calls.load(Ordering::SeqCst), 1, "{proto}: the name is resolved once per target");
        assert!(r.findings.is_empty(), "{proto}");
        assert_eq!(r.stats.reachable, 0, "{proto}");
        assert!(r.warnings.iter().any(|w| w.contains("127.0.0.1") && w.contains("could not connect")), "{proto}: {:?}", r.warnings);
        assert_eq!(r.contacts.len(), 1);
        let c = &r.contacts[0];
        assert_eq!(c.address, Some(ip(A)));
        assert_eq!(c.resolved_by, Some(ResolvedBy::Dns));
        assert_eq!(c.outcome, Outcome::Unreachable);
        untouched(&b, &format!("{proto}: the second resolved address"));
    }
}

/// Unpinned, both listening: the first resolved address gets every
/// connection (one for SSH, all of the TLS handshakes), the second none, and
/// every finding records the address used.
#[test]
fn an_unpinned_name_is_contacted_on_its_first_address_only() {
    let (port, a, b) = pair(true, true);
    let served = sshd(a.unwrap());
    let b = b.unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let targets = list(&format!("[[target]]\nhost = \"multi.test\"\nport = {port}\nprotocol = \"ssh\"\n"));
    let r = probe(&targets, &opts(resolver("multi.test", vec![ip(A), ip(B)], calls.clone())));
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    assert_eq!(served.load(Ordering::SeqCst), 1);
    assert!(!r.findings.is_empty());
    for f in &r.findings {
        assert_eq!(f.address.as_deref(), Some("127.0.0.1"), "{f:?}");
        assert_eq!(f.location.path, format!("ssh://multi.test:{port}"), "the location stays the allow-list name");
    }
    assert_eq!(r.contacts[0].outcome, Outcome::Ok);
    untouched(&b, "the second resolved address");
}

#[test]
fn tls_handshakes_all_go_to_the_one_address() {
    let (port, a, b) = pair(true, true);
    let served = tlsd(a.unwrap());
    let b = b.unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let targets = list(&format!("[[target]]\nhost = \"multi.test\"\nport = {port}\nprotocol = \"tls\"\n"));
    let r = probe(&targets, &opts(resolver("multi.test", vec![ip(A), ip(B)], calls.clone())));
    assert_eq!(calls.load(Ordering::SeqCst), 1, "resolved once, not once per handshake");
    assert!(r.stats.tls_handshakes > 0, "{:?}", r.warnings);
    assert!(served.load(Ordering::SeqCst) >= 7, "every handshake reached the first address");
    assert!(r.findings.iter().all(|f| f.address.as_deref() == Some("127.0.0.1")));
    untouched(&b, "the second resolved address");
}

/// A pin selects the address, even one DNS does not list first, and no
/// resolution is made at all.
#[test]
fn a_pin_is_the_only_address_contacted() {
    let (port, a, b) = pair(true, true);
    let a = a.unwrap();
    let served = sshd(b.unwrap());
    let calls = Arc::new(AtomicUsize::new(0));
    let targets = list(&format!("[[target]]\nhost = \"multi.test\"\nport = {port}\nprotocol = \"ssh\"\naddress = \"127.0.0.2\"\n"));
    assert_eq!(targets[0].address, Some(ip(B)));
    let r = probe(&targets, &opts(resolver("multi.test", vec![ip(A), ip(B)], calls.clone())));
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    assert_eq!(calls.load(Ordering::SeqCst), 0, "a pinned target is never resolved");
    assert_eq!(served.load(Ordering::SeqCst), 1);
    assert!(!r.findings.is_empty());
    assert!(r.findings.iter().all(|f| f.address.as_deref() == Some("127.0.0.2")));
    assert_eq!(r.contacts[0].resolved_by, Some(ResolvedBy::Pin));
    untouched(&a, "the first resolved address of a pinned name");
}

/// A pin whose address refuses is reported unreachable; DNS is not used as a
/// fallback.
#[test]
fn a_refused_pin_does_not_fall_back_to_dns() {
    let (port, a, b) = pair(true, false);
    let a = a.unwrap();
    assert!(b.is_none());
    let calls = Arc::new(AtomicUsize::new(0));
    let targets = list(&format!("[[target]]\nhost = \"multi.test\"\nport = {port}\nprotocol = \"tls\"\naddress = \"127.0.0.2\"\n"));
    let r = probe(&targets, &opts(resolver("multi.test", vec![ip(A)], calls.clone())));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(r.contacts[0].outcome, Outcome::Unreachable);
    assert_eq!(r.contacts[0].address, Some(ip(B)));
    untouched(&a, "the resolved address of a pinned name");
}

#[test]
fn an_ip_literal_host_is_not_resolved() {
    let (port, a, _) = pair(true, false);
    let served = sshd(a.unwrap());
    let calls = Arc::new(AtomicUsize::new(0));
    let targets = list(&format!("[[target]]\nhost = \"127.0.0.1\"\nport = {port}\nprotocol = \"ssh\"\n"));
    let r = probe(&targets, &opts(resolver("unused.test", vec![], calls.clone())));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(served.load(Ordering::SeqCst), 1);
    assert_eq!(r.contacts[0].resolved_by, Some(ResolvedBy::Literal));
    assert!(r.findings.iter().all(|f| f.address.as_deref() == Some("127.0.0.1")));
}

#[test]
fn a_name_that_resolves_to_nothing_is_reported() {
    let calls = Arc::new(AtomicUsize::new(0));
    let targets = list("[[target]]\nhost = \"empty.test\"\nport = 22\nprotocol = \"ssh\"\n\n[[target]]\nhost = \"gone.test\"\nport = 22\nprotocol = \"ssh\"\n");
    let r = probe(&targets, &opts(resolver("empty.test", vec![], calls)));
    assert_eq!(r.contacts.len(), 2);
    for c in &r.contacts {
        assert_eq!(c.outcome, Outcome::Unresolved, "{c:?}");
        assert_eq!(c.address, None);
    }
    assert_eq!(r.warnings.len(), 2, "{:?}", r.warnings);
}

// --- Audit hook ---------------------------------------------------------------

/// The audit callback sees every target, including failures, in order, and
/// an error from it stops the run before the next target.
#[test]
fn every_target_reaches_the_audit_callback() {
    let (port, a, _) = pair(true, false);
    let served = sshd(a.unwrap());
    let (closed, _, _) = pair(false, false);
    let targets = list(&format!(
        "[[target]]\nhost = \"127.0.0.1\"\nport = {port}\nprotocol = \"ssh\"\n\n\
         [[target]]\nhost = \"127.0.0.1\"\nport = {closed}\nprotocol = \"tls\"\n\n\
         [[target]]\nhost = \"127.0.0.1\"\nport = {closed}\nprotocol = \"ldap-starttls\"\n"
    ));
    let mut seen: Vec<Contact> = Vec::new();
    let r = probe_with(&targets, &ProbeOptions::default(), &mut |c| {
        seen.push(c.clone());
        Ok(())
    })
    .unwrap();
    // An attempt record precedes every contact; only final records are kept.
    let finals: Vec<Contact> = seen.iter().filter(|c| c.outcome != Outcome::Attempt).cloned().collect();
    assert_eq!(finals, r.contacts);
    let outcomes: Vec<Outcome> = seen.iter().map(|c| c.outcome).collect();
    assert_eq!(outcomes, [Outcome::Attempt, Outcome::Ok, Outcome::Attempt, Outcome::Unreachable, Outcome::Attempt, Outcome::Unreachable]);
    assert_eq!(seen[2].target, format!("tls://127.0.0.1:{closed}"));
    assert_eq!(seen[2].address, seen[3].address);
    assert_eq!(seen[4].target, format!("ldap-starttls://127.0.0.1:{closed}"));
    assert_eq!(served.load(Ordering::SeqCst), 1, "only the ssh target reaches the server");

    let mut n = 0;
    let err = probe_with(&targets, &ProbeOptions::default(), &mut |_| {
        n += 1;
        Err(std::io::Error::other("disk full"))
    })
    .unwrap_err();
    assert_eq!(err.to_string(), "disk full");
    assert_eq!(n, 1, "no target is started after the audit log fails");
    assert_eq!(served.load(Ordering::SeqCst), 1, "an attempt that cannot be recorded is not made");
}

// --- Protocol values and proxies --------------------------------------------

/// Every STARTTLS protocol value loads and is selectable, and loading
/// contacts nothing. Probing them is tested in tests/starttls_smtp.rs (08-02)
/// and tests/starttls_ldap_pg.rs (08-04).
#[test]
fn starttls_protocols_load_and_are_selectable() {
    let (port, a, _) = pair(true, false);
    let a = a.unwrap();
    for proto in ["smtp-starttls", "ldap-starttls", "postgres-starttls"] {
        let l = AllowList::from_toml(&format!("[[target]]\nhost = \"127.0.0.1\"\nport = {port}\nprotocol = \"{proto}\"\n")).unwrap();
        assert_eq!(l.targets[0].protocol.scheme(), proto);
        assert_eq!(l.targets[0].to_string(), format!("{proto}://127.0.0.1:{port}"));
        assert_eq!(l.select(&[format!("{proto}://127.0.0.1:{port}")]).unwrap(), l.targets);
    }
    assert_eq!(Protocol::SmtpStarttls.scheme(), "smtp-starttls");
    assert_eq!(Protocol::LdapStarttls.scheme(), "ldap-starttls");
    assert_eq!(Protocol::PostgresStarttls.scheme(), "postgres-starttls");
    untouched(&a, "a STARTTLS target that was only loaded");
}

const PROXY: &str = "[[proxy]]\nname = \"dmz\"\nprotocol = \"socks5\"\nhost = \"127.0.0.1\"\nport = PORT\nusername_env = \"AEGISQ_TEST_SOCKS_USER\"\npassword_env = \"AEGISQ_TEST_SOCKS_PASS\"\n";

/// Proxied targets load with their proxy entry. Since 08-05 they are probed
/// through it (tests/socks5.rs); here the credential variables the proxy
/// names are unset, so nothing is sent to the proxy or the target.
#[test]
fn proxied_targets_load_and_unset_credentials_send_nothing() {
    let (port, a, b) = pair(true, true);
    let (proxy_l, target_l) = (a.unwrap(), b.unwrap());
    let text = format!(
        "{}\n[[target]]\nhost = \"127.0.0.2\"\nport = {port}\nprotocol = \"tls\"\nproxy = \"dmz\"\n\n\
         [[target]]\nhost = \"inner.test\"\nport = {port}\nprotocol = \"ssh\"\nproxy = \"dmz\"\naddress = \"127.0.0.2\"\n",
        PROXY.replace("PORT", &port.to_string())
    );
    let l = AllowList::from_toml(&text).unwrap();
    assert_eq!(l.proxies.len(), 1);
    let p = l.targets[0].proxy.as_ref().unwrap();
    assert_eq!((p.name.as_str(), p.host.as_str(), p.port), ("dmz", "127.0.0.1", port));
    assert_eq!(p.username_env.as_deref(), Some("AEGISQ_TEST_SOCKS_USER"));
    let calls = Arc::new(AtomicUsize::new(0));
    let r = probe(&l.targets, &opts(resolver("inner.test", vec![ip(B)], calls.clone())));
    assert_eq!(calls.load(Ordering::SeqCst), 0, "a proxied name is never resolved locally");
    assert!(r.contacts.iter().all(|c| c.outcome == Outcome::Skipped && c.proxy.as_deref() == Some("dmz")), "{:?}", r.contacts);
    // Only the proxy's name is reported; its credentials' variable names are not.
    let all = format!("{:?}{:?}{:?}", r.warnings, r.contacts, r.findings);
    assert!(!all.contains("AEGISQ_TEST_SOCKS"), "{all}");
    untouched(&proxy_l, "the proxy");
    untouched(&target_l, "the proxied target");
}

#[test]
fn a_proxy_that_is_not_an_allow_list_entry_is_rejected() {
    let undefined = "[[target]]\nhost = \"a.example\"\nport = 443\nprotocol = \"tls\"\nproxy = \"dmz\"\n";
    let err = AllowList::from_toml(undefined).unwrap_err();
    assert!(matches!(err, AllowListError::Invalid(1, _)), "{err}");
    assert!(err.to_string().contains("'dmz' is not a [[proxy]] entry"), "{err}");

    // A proxy defined under another name is not a match either.
    let other = format!("{}\n{undefined}", PROXY.replace("PORT", "1080").replace("\"dmz\"", "\"edge\""));
    assert!(AllowList::from_toml(&other).is_err());

    // Proxy entries are validated like targets.
    for (from, to) in [
        ("host = \"127.0.0.1\"", "host = \"*.proxy.example\""),
        ("host = \"127.0.0.1\"", "host = \"10.0.0.0/8\""),
        ("host = \"127.0.0.1\"", "host = \"socks5://proxy.example\""),
        ("port = 1080", "port = 0"),
        ("protocol = \"socks5\"", "protocol = \"http\""),
        ("name = \"dmz\"", "name = \"\""),
        ("name = \"dmz\"", "name = \"has space\""),
        ("username_env = \"AEGISQ_TEST_SOCKS_USER\"\n", ""),
        ("password_env = \"AEGISQ_TEST_SOCKS_PASS\"", "password_env = \"NOT-A-NAME\""),
        ("password_env = \"AEGISQ_TEST_SOCKS_PASS\"", "password_env = \"1X\""),
        ("port = 1080", "port = 1080\naddress = \"0.0.0.0\""),
        ("port = 1080", "port = 1080\nproxy = \"dmz\""),
    ] {
        let p = PROXY.replace("PORT", "1080").replace(from, to);
        let text = format!("{p}\n{undefined}");
        assert!(AllowList::from_toml(&text).is_err(), "accepted proxy with {to:?}");
    }

    // Two proxies with one name.
    let twice = format!("{p}{p}\n{undefined}", p = PROXY.replace("PORT", "1080"));
    assert!(AllowList::from_toml(&twice).unwrap_err().to_string().contains("twice"));
}

#[test]
fn a_proxy_with_credentials_must_not_be_found_by_dns() {
    let target = "\n[[target]]\nhost = \"a.example\"\nport = 443\nprotocol = \"tls\"\nproxy = \"dmz\"\n";
    let named = PROXY.replace("PORT", "1080").replace("host = \"127.0.0.1\"", "host = \"socks.corp.example\"");
    let err = AllowList::from_toml(&format!("{named}{target}")).unwrap_err().to_string();
    assert!(err.contains("address pin"), "{err}");
    // A pin, or an IP address as the host, is accepted.
    let pinned = named.replace("port = 1080", "port = 1080\naddress = \"10.20.0.9\"");
    assert!(AllowList::from_toml(&format!("{pinned}{target}")).is_ok());
    for ip in ["10.20.0.9", "[::1]"] {
        let by_ip = named.replace("socks.corp.example", ip);
        assert!(AllowList::from_toml(&format!("{by_ip}{target}")).is_ok(), "{ip}");
    }
    // Without credentials a named, unpinned proxy is still allowed.
    let open = named.replace("username_env = \"AEGISQ_TEST_SOCKS_USER\"\n", "").replace("password_env = \"AEGISQ_TEST_SOCKS_PASS\"\n", "");
    assert!(AllowList::from_toml(&format!("{open}{target}")).is_ok());
}

#[test]
fn credentials_in_the_allow_list_are_refused_without_echoing_them() {
    for key in ["password", "username"] {
        let text = format!(
            "{}{key} = \"hunter2-literal\"\n\n[[target]]\nhost = \"a.example\"\nport = 443\nprotocol = \"tls\"\nproxy = \"dmz\"\n",
            PROXY.replace("PORT", "1080")
        );
        let err = AllowList::from_toml(&text).unwrap_err().to_string();
        assert!(err.contains("_env"), "{err}");
        assert!(!err.contains("hunter2-literal"), "the credential was echoed: {err}");
    }
    // A credential written where its variable's name belongs is refused
    // without being echoed either.
    for key in ["username_env", "password_env"] {
        let text = format!(
            "{}\n[[target]]\nhost = \"a.example\"\nport = 443\nprotocol = \"tls\"\nproxy = \"dmz\"\n",
            PROXY.replace("PORT", "1080").replace(
                &format!("{key} = \"AEGISQ_TEST_SOCKS_{}\"", if key == "username_env" { "USER" } else { "PASS" }),
                &format!("{key} = \"hunter2-literal!\"")
            )
        );
        let err = AllowList::from_toml(&text).unwrap_err().to_string();
        assert!(err.contains(key), "{err}");
        assert!(!err.contains("hunter2"), "the credential was echoed: {err}");
    }
}

/// `getaddrinfo` reads numeric shorthand like `inet_aton` (`010.0.0.1` is
/// 8.0.0.1), so a host that is not a standard address but looks numeric is
/// refused rather than contacted at an address nobody wrote (T34).
#[test]
fn numeric_shorthand_hosts_are_refused() {
    for host in ["010.0.0.1", "127.1", "0x7f.1", "2130706433", "10.1", "0x7f000001", "1.2.3.4.5", "example.123"] {
        let text = format!("[[target]]\nhost = \"{host}\"\nport = 22\nprotocol = \"ssh\"\n");
        let err = AllowList::from_toml(&text).expect_err(host).to_string();
        assert!(err.contains("four decimal octets"), "{host}: {err}");
    }
    for host in ["10.0.0.1", "123.example", "0xcafe.example", "1password.example", "a1.b2.example"] {
        let text = format!("[[target]]\nhost = \"{host}\"\nport = 22\nprotocol = \"ssh\"\n");
        assert!(AllowList::from_toml(&text).is_ok(), "{host}");
    }
}

#[test]
fn pins_are_exact_addresses() {
    let entry = |addr: &str, host: &str| format!("[[target]]\nhost = \"{host}\"\nport = 443\nprotocol = \"tls\"\naddress = \"{addr}\"\n");
    for (addr, host) in [
        ("192.0.2.1", "a.example"),
        ("2001:db8::1", "a.example"),
        ("[2001:DB8::1]", "a.example"),
        ("192.0.2.1", "192.0.2.1"),
        ("2001:db8::1", "2001:DB8::1"),
    ] {
        let l = AllowList::from_toml(&entry(addr, host)).unwrap_or_else(|e| panic!("{addr} for {host}: {e}"));
        assert!(l.targets[0].address.is_some());
    }
    for (addr, host) in [
        ("a.example", "a.example"),
        ("192.0.2.0/24", "a.example"),
        ("192.0.2.*", "a.example"),
        ("0.0.0.0", "a.example"),
        ("::", "a.example"),
        ("224.0.0.1", "a.example"),
        ("ff02::1", "a.example"),
        ("255.255.255.255", "a.example"),
        ("", "a.example"),
        ("192.0.2.2", "192.0.2.1"),
    ] {
        assert!(AllowList::from_toml(&entry(addr, host)).is_err(), "accepted pin {addr:?} for {host}");
    }
    // The same endpoint twice with different pins is ambiguous; an exact
    // repeat is counted once, as before.
    let twice = format!("{}\n{}", entry("192.0.2.1", "a.example"), entry("192.0.2.2", "a.example"));
    assert!(AllowList::from_toml(&twice).unwrap_err().to_string().contains("twice"));
    let same = format!("{}\n{}", entry("192.0.2.1", "a.example"), entry("192.0.2.1", "a.example"));
    assert_eq!(AllowList::from_toml(&same).unwrap().targets.len(), 1);
    let unpinned_and_pinned =
        format!("[[target]]\nhost = \"a.example\"\nport = 443\nprotocol = \"tls\"\n\n{}", entry("192.0.2.1", "a.example"));
    assert!(AllowList::from_toml(&unpinned_and_pinned).is_err());
}

// --- Compatibility ----------------------------------------------------------

/// `tests/compat/v0.4.0/allow-list.toml` is the example allow-list as 0.4.0
/// shipped it; it must load unchanged, into the same targets.
#[test]
fn allow_lists_from_v0_4_load_unchanged() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/compat/v0.4.0/allow-list.toml");
    let l = AllowList::from_file(std::path::Path::new(path)).unwrap();
    let names: Vec<String> = l.targets.iter().map(ToString::to_string).collect();
    assert_eq!(names, ["tls://online.bank.example:443", "ssh://10.20.0.5:22"]);
    assert!(l.targets.iter().all(|t| t.address.is_none() && t.proxy.is_none()));
    assert!(l.proxies.is_empty());
    assert_eq!(l.select(&["10.20.0.5:22".into()]).unwrap()[0].protocol, Protocol::Ssh);

    // Other 0.4-era spellings: an IPv6 host in brackets and in upper case, a
    // duplicate entry, mixed-case names.
    let old = "[[target]]\nhost = \"[2001:DB8::A]\"\nport = 8443\nprotocol = \"tls\"\n\n\
               [[target]]\nhost = \"Gw.Bank.Example\"\nport = 22\nprotocol = \"ssh\"\n\n\
               [[target]]\nhost = \"gw.bank.example\"\nport = 22\nprotocol = \"ssh\"\n";
    let l = AllowList::from_toml(old).unwrap();
    let names: Vec<String> = l.targets.iter().map(ToString::to_string).collect();
    assert_eq!(names, ["tls://[2001:db8::a]:8443", "ssh://gw.bank.example:22"]);
}
