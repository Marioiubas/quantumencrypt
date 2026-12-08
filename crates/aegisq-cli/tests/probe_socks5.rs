//! End-to-end: `aegisq probe` through an allow-listed SOCKS5 proxy
//! (workstream 08-05). The proxy's credentials reach the proxy and nothing
//! else: no report format, warning or audit-log line carries them, and a
//! target outside the allow-list sends the proxy nothing and exits 2.
#![cfg(feature = "probe")]

use serde_json::Value;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

const USER: &str = "svc-segment-31b9";
const PASS: &str = "Socks-Pass-e47a-never-in-reports";

/// An unencrypted SSH binary packet holding a KEXINIT (RFC 4253 §6, §7.1).
fn kexinit() -> Vec<u8> {
    let mut p = vec![20u8];
    p.extend([1u8; 16]);
    for l in ["curve25519-sha256", "ssh-ed25519", "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""] {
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

fn fake_sshd() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            s.set_read_timeout(Some(Duration::from_secs(5))).ok();
            let mut w = s.try_clone().unwrap();
            let _ = w.write_all(b"SSH-2.0-OpenSSH_9.9\r\n");
            let _ = w.write_all(&kexinit());
            let _ = BufReader::new(s).read_line(&mut String::new());
        }
    });
    port
}

fn read_n(s: &mut TcpStream, n: usize) -> Option<Vec<u8>> {
    let mut b = vec![0u8; n];
    s.read_exact(&mut b).ok()?;
    Some(b)
}

fn pipe(mut from: TcpStream, mut to: TcpStream) {
    let _ = std::io::copy(&mut from, &mut to);
    let _ = to.shutdown(Shutdown::Write);
}

/// A SOCKS5 proxy that requires `USER`/`PASS` and connects every request,
/// whatever its address, to `upstream` on 127.0.0.1. Counts connections.
fn socks_proxy(upstream: u16) -> (u16, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let n = Arc::new(AtomicUsize::new(0));
    let count = n.clone();
    std::thread::spawn(move || {
        for c in l.incoming().flatten() {
            count.fetch_add(1, Ordering::SeqCst);
            std::thread::spawn(move || {
                let session = || -> Option<()> {
                    let mut c = c;
                    c.set_read_timeout(Some(Duration::from_secs(5))).ok();
                    let h = read_n(&mut c, 2)?;
                    let methods = read_n(&mut c, usize::from(h[1]))?;
                    if !methods.contains(&2) {
                        c.write_all(&[5, 0xff]).ok()?;
                        return None;
                    }
                    c.write_all(&[5, 2]).ok()?;
                    let a = read_n(&mut c, 2)?;
                    let u = read_n(&mut c, usize::from(a[1]))?;
                    let pl = read_n(&mut c, 1)?;
                    let p = read_n(&mut c, usize::from(pl[0]))?;
                    let ok = u == USER.as_bytes() && p == PASS.as_bytes();
                    c.write_all(&[1, u8::from(!ok)]).ok()?;
                    if !ok {
                        return None;
                    }
                    let r = read_n(&mut c, 4)?;
                    let len = match r[3] {
                        1 => 4,
                        4 => 16,
                        3 => usize::from(read_n(&mut c, 1)?[0]),
                        _ => return None,
                    };
                    read_n(&mut c, len + 2)?;
                    let up = TcpStream::connect(("127.0.0.1", upstream)).ok()?;
                    c.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).ok()?;
                    c.set_read_timeout(None).ok();
                    let (c2, up2) = (c.try_clone().ok()?, up.try_clone().ok()?);
                    let t = std::thread::spawn(move || pipe(c2, up2));
                    pipe(up, c);
                    let _ = t.join();
                    Some(())
                };
                let _ = session();
            });
        }
    });
    (port, n)
}

fn allow_list(dir: &std::path::Path, proxy_port: u16, ssh_port: u16) -> String {
    let text = format!(
        "[[proxy]]\nname = \"dmz\"\nprotocol = \"socks5\"\nhost = \"127.0.0.1\"\nport = {proxy_port}\n\
         username_env = \"AEGISQ_CLI_SOCKS_USER\"\npassword_env = \"AEGISQ_CLI_SOCKS_PASS\"\n\n\
         [[target]]\nhost = \"bastion.segment.test\"\nport = {ssh_port}\nprotocol = \"ssh\"\nproxy = \"dmz\"\n\n\
         [[target]]\nhost = \"db.segment.test\"\nport = {ssh_port}\nprotocol = \"ssh\"\nproxy = \"dmz\"\naddress = \"127.0.0.1\"\n"
    );
    let p = dir.join("allow.toml");
    std::fs::write(&p, text).unwrap();
    p.to_str().unwrap().to_string()
}

fn aegisq(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_aegisq"))
        .args(args)
        .env("AEGISQ_CLI_SOCKS_USER", USER)
        .env("AEGISQ_CLI_SOCKS_PASS", PASS)
        .output()
        .unwrap()
}

#[test]
fn credentials_reach_the_proxy_and_no_output() {
    let dir = tempfile::tempdir().unwrap();
    let (proxy_port, proxied) = socks_proxy(fake_sshd());
    let list = allow_list(dir.path(), proxy_port, 22);
    let out_path = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
    let (json, cbom, sarif, md, log) =
        (out_path("p.json"), out_path("p.cdx.json"), out_path("p.sarif"), out_path("p.md"), out_path("audit.jsonl"));
    let out = aegisq(&[
        "probe",
        "--allow-list",
        &list,
        "--json",
        &json,
        "--cbom",
        &cbom,
        "--sarif",
        &sarif,
        "--markdown",
        &md,
        "--audit-log",
        &log,
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(proxied.load(Ordering::SeqCst), 2, "one connection per SSH target, both through the proxy");

    // Both targets were probed through the proxy, with the authenticated
    // session the credentials opened.
    let audit: Vec<Value> = std::fs::read_to_string(&log).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    let finals: Vec<&Value> = audit.iter().filter(|l| l["outcome"] != "attempt").collect();
    assert_eq!(finals.len(), 2, "{audit:?}");
    for l in &audit {
        assert_eq!(l["proxy"], "dmz");
        assert_eq!(l["proxy_address"], "127.0.0.1");
    }
    assert_eq!((finals[0]["outcome"].as_str(), finals[0]["resolved_by"].as_str()), (Some("ok"), Some("proxy")));
    assert!(finals[0]["address"].is_null());
    assert_eq!((finals[1]["outcome"].as_str(), finals[1]["resolved_by"].as_str()), (Some("ok"), Some("pin")));
    assert_eq!(finals[1]["address"], "127.0.0.1");

    let report: Value = serde_json::from_str(&std::fs::read_to_string(&json).unwrap()).unwrap();
    let fs = report["findings"].as_array().unwrap();
    assert!(fs.iter().any(|f| f["location"]["path"] == "ssh://bastion.segment.test:22" && f["address"].is_null()));
    assert!(fs.iter().any(|f| f["location"]["path"] == "ssh://db.segment.test:22" && f["address"] == "127.0.0.1"));
    assert!(fs.iter().all(|f| f["notes"].as_array().unwrap().iter().any(|n| n.as_str().is_some_and(|n| n.contains("SOCKS5 proxy 'dmz'")))));

    let mut everything = String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    for p in [&json, &cbom, &sarif, &md, &log] {
        everything.push_str(&std::fs::read_to_string(p).unwrap());
    }
    for secret in [USER, PASS] {
        assert!(!everything.contains(secret), "a credential value reached the output");
    }
    assert!(!everything.contains("AEGISQ_CLI_SOCKS"), "a credential variable name reached the output");
}

/// The target is checked against the allow-list before any byte goes to the
/// proxy: an unlisted request exits 2 and the proxy receives nothing.
#[test]
fn an_unlisted_target_sends_the_proxy_nothing_and_exits_2() {
    let dir = tempfile::tempdir().unwrap();
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    proxy.set_nonblocking(true).unwrap();
    let list = allow_list(dir.path(), proxy.local_addr().unwrap().port(), 22);
    for request in ["ssh://other.segment.test:22", "bastion.segment.test:2222", "tls://bastion.segment.test:22"] {
        let out = aegisq(&["probe", "--allow-list", &list, request]);
        assert_eq!(out.status.code(), Some(2), "{request}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("is not in the allow-list"), "{request}");
    }
    std::thread::sleep(Duration::from_millis(100));
    assert!(proxy.accept().is_err(), "the proxy was contacted for an unlisted target");
}
