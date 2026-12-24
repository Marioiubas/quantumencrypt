//! End-to-end: `aegisq probe` refuses endpoints outside the allow-list, and
//! probes a (fake) SSH server into every report format.
#![cfg(feature = "probe")]

use serde_json::Value;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::time::Duration;

fn aegisq(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_aegisq")).args(args).output().unwrap()
}

/// An unencrypted SSH binary packet holding a KEXINIT (RFC 4253 §6, §7.1).
fn kexinit(kex: &str, hostkeys: &str, ciphers: &str, macs: &str) -> Vec<u8> {
    let mut p = vec![20u8];
    p.extend([1u8; 16]);
    for l in [kex, hostkeys, ciphers, ciphers, macs, macs, "none", "none", "", ""] {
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

fn fake_sshd(kex: &'static str) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            s.set_read_timeout(Some(Duration::from_secs(5))).ok();
            let mut w = s.try_clone().unwrap();
            let _ = w.write_all(b"SSH-2.0-OpenSSH_8.9p1\r\n");
            let _ = w.write_all(&kexinit(kex, "rsa-sha2-512,ssh-ed25519", "aes128-ctr", "hmac-sha1"));
            let _ = BufReader::new(s).read_line(&mut String::new());
        }
    });
    port
}

fn allow_list(dir: &std::path::Path, entries: &[(u16, &str)]) -> String {
    let mut s = String::new();
    for (port, proto) in entries {
        s.push_str(&format!("[[target]]\nhost = \"127.0.0.1\"\nport = {port}\nprotocol = \"{proto}\"\n\n"));
    }
    let p = dir.join("allow.toml");
    std::fs::write(&p, s).unwrap();
    p.to_str().unwrap().to_string()
}

#[test]
fn refuses_unlisted_targets_without_connecting() {
    let dir = tempfile::tempdir().unwrap();
    let trap = TcpListener::bind("127.0.0.1:0").unwrap();
    trap.set_nonblocking(true).unwrap();
    let trap_port = trap.local_addr().unwrap().port();
    let list = allow_list(dir.path(), &[(trap_port.wrapping_add(1).max(1), "tls")]);

    let out = aegisq(&["probe", "--allow-list", &list, &format!("127.0.0.1:{trap_port}")]);
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("is not in the allow-list; refusing to probe it"), "{err}");
    std::thread::sleep(Duration::from_millis(100));
    assert!(trap.accept().is_err(), "an unlisted endpoint was contacted");

    // Wildcards and ranges are rejected when the list is loaded.
    std::fs::write(dir.path().join("bad.toml"), "[[target]]\nhost = \"*.example.com\"\nport = 443\nprotocol = \"tls\"\n").unwrap();
    let out = aegisq(&["probe", "--allow-list", dir.path().join("bad.toml").to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("wildcard"));
}

#[test]
fn probes_ssh_into_every_format() {
    let dir = tempfile::tempdir().unwrap();
    let port = fake_sshd("curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256,kex-strict-s-v00@openssh.com");
    let list = allow_list(dir.path(), &[(port, "ssh")]);
    let j = dir.path().join("probe.json");
    let cbom = dir.path().join("probe.cdx.json");
    let sarif = dir.path().join("probe.sarif");
    let md = dir.path().join("probe.md");
    let out = aegisq(&[
        "probe",
        "--allow-list",
        &list,
        "--json",
        j.to_str().unwrap(),
        "--cbom",
        cbom.to_str().unwrap(),
        "--sarif",
        sarif.to_str().unwrap(),
        "--markdown",
        md.to_str().unwrap(),
        "--fail-on",
        "high",
    ]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(&format!("ssh://127.0.0.1:{port}")), "{stdout}");

    let r: Value = serde_json::from_str(&std::fs::read_to_string(&j).unwrap()).unwrap();
    assert_eq!(r["live_probe"], true);
    let fs = r["findings"].as_array().unwrap();
    let kex = fs.iter().find(|f| f["asset"]["type"] == "protocol").expect("a KEX summary");
    assert_eq!(kex["asset"]["pq_offered"], false);
    assert_eq!(kex["detector"], "probe.ssh");
    assert!(kex["location"]["line"].is_null());
    assert!(fs.iter().all(|f| f["location"]["path"] == format!("ssh://127.0.0.1:{port}")));
    // SHA-1 MAC and RSA host keys are reported too.
    assert!(fs.iter().any(|f| f["algorithm"]["name"].as_str().is_some_and(|n| n.contains("SHA-1"))));

    let md = std::fs::read_to_string(&md).unwrap();
    assert!(md.contains("Live probes of allow-listed endpoints only"));
    assert!(!md.contains("No network connections were made"));
    let c: Value = serde_json::from_str(&std::fs::read_to_string(&cbom).unwrap()).unwrap();
    assert_eq!(c["bomFormat"], "CycloneDX");
    let s: Value = serde_json::from_str(&std::fs::read_to_string(&sarif).unwrap()).unwrap();
    assert!(!s["runs"][0]["results"].as_array().unwrap().is_empty());

    // Classical-only key exchange is high priority under the default policy,
    // so the --fail-on gate trips.
    assert_eq!(out.status.code(), Some(1), "{}", String::from_utf8_lossy(&out.stderr));

    // The JSON report feeds `aegisq diff` like a scan report.
    let d = aegisq(&["diff", j.to_str().unwrap(), j.to_str().unwrap()]);
    assert_eq!(d.status.code(), Some(0), "{}", String::from_utf8_lossy(&d.stderr));
}

/// docs/ALLOWLIST.md: a target can only use a proxy that is itself an entry
/// of the allow-list; anything else is refused at load with exit 2.
#[test]
fn a_proxy_outside_the_allow_list_is_exit_2() {
    let dir = tempfile::tempdir().unwrap();
    let list = dir.path().join("allow.toml");
    std::fs::write(&list, "[[target]]\nhost = \"127.0.0.1\"\nport = 443\nprotocol = \"tls\"\nproxy = \"corp\"\n").unwrap();
    let out = aegisq(&["probe", "--allow-list", list.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("'corp' is not a [[proxy]] entry"), "{err}");
}

fn audit_lines(path: &std::path::Path) -> Vec<Value> {
    std::fs::read_to_string(path).unwrap().lines().map(|l| serde_json::from_str(l).expect("one JSON object per line")).collect()
}

/// A PostgreSQL server that answers every SSLRequest with 'N'.
fn postgres_without_ssl() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            s.set_read_timeout(Some(Duration::from_secs(5))).ok();
            let mut request = [0u8; 8];
            if s.read_exact(&mut request).is_ok() {
                let _ = s.write_all(b"N");
            }
            let _ = s.read_to_end(&mut Vec::new());
        }
    });
    port
}

/// `--audit-log` appends one JSON line per target, including failures, and
/// one for a refused request; earlier lines are kept.
#[test]
fn audit_log_records_every_contact_and_appends() {
    let dir = tempfile::tempdir().unwrap();
    let port = fake_sshd("curve25519-sha256");
    let closed = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port(); // dropped: refuses
    let pg = postgres_without_ssl();
    let list = allow_list(dir.path(), &[(port, "ssh"), (closed, "tls"), (pg, "postgres-starttls")]);
    let log = dir.path().join("audit.jsonl");
    let out = aegisq(&["probe", "--allow-list", &list, "--audit-log", log.to_str().unwrap(), "--format", "json"]);
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));

    let all = audit_lines(&log);
    assert_eq!(all.len(), 6, "{all:?}");
    // A contacted target has an attempt line, with the same address, ahead
    // of its final line.
    let attempts: Vec<&Value> = all.iter().filter(|l| l["outcome"] == "attempt").collect();
    assert_eq!(attempts.len(), 3, "{all:?}");
    assert_eq!(all[0]["outcome"], "attempt");
    assert_eq!(all[0]["target"], format!("ssh://127.0.0.1:{port}"));
    assert_eq!(all[0]["address"], "127.0.0.1");
    assert_eq!(all[2]["outcome"], "attempt");
    assert_eq!(all[2]["target"], format!("tls://127.0.0.1:{closed}"));
    let lines: Vec<Value> = all.iter().filter(|l| l["outcome"] != "attempt").cloned().collect();
    assert_eq!(lines.len(), 3, "{lines:?}");
    let get = |i: usize, k: &str| lines[i][k].clone();
    assert_eq!(get(0, "target"), format!("ssh://127.0.0.1:{port}"));
    assert_eq!(get(0, "outcome"), "ok");
    assert_eq!(get(0, "address"), "127.0.0.1");
    assert_eq!(get(0, "resolved_by"), "literal");
    assert_eq!(get(1, "target"), format!("tls://127.0.0.1:{closed}"));
    assert_eq!(get(1, "outcome"), "unreachable");
    assert_eq!(get(1, "address"), "127.0.0.1");
    assert!(get(1, "detail").as_str().is_some_and(|d| !d.is_empty()));
    assert_eq!(get(2, "target"), format!("postgres-starttls://127.0.0.1:{pg}"));
    assert_eq!(get(2, "outcome"), "failed");
    assert_eq!(get(2, "address"), "127.0.0.1");
    assert_eq!(get(2, "detail"), "STARTTLS refused: the server answered 'N' (SSL is not available)");
    for l in &all {
        let ts = l["timestamp"].as_str().unwrap();
        assert!(ts.ends_with('Z') && ts.len() == 20, "{ts}");
        assert!(l.get("user").is_some() && l.get("proxy").is_some());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&log).unwrap().permissions().mode() & 0o777, 0o600);
    }

    // Every finding in the report records the address used.
    let r: Value = serde_json::from_slice(&out.stdout).unwrap();
    let fs = r["findings"].as_array().unwrap();
    assert!(!fs.is_empty());
    assert!(fs.iter().all(|f| f["address"] == "127.0.0.1"), "{fs:?}");

    // A second run appends; every refused request is recorded and the run exits 2.
    let out = aegisq(&["probe", "--allow-list", &list, "--audit-log", log.to_str().unwrap(), "tls://192.0.2.7:443", "tls://192.0.2.8:443"]);
    assert_eq!(out.status.code(), Some(2));
    let lines = audit_lines(&log);
    assert_eq!(lines.len(), 8);
    for (line, target) in [(6, "tls://192.0.2.7:443"), (7, "tls://192.0.2.8:443")] {
        assert_eq!(lines[line]["target"], target);
        assert_eq!(lines[line]["outcome"], "refused");
        assert!(lines[line]["address"].is_null());
    }
}

/// The audit log is opened before anything is contacted: if it cannot be,
/// nothing is, and the run exits 2. A symbolic link is never followed.
#[test]
fn an_unwritable_audit_log_stops_the_run_before_any_contact() {
    let dir = tempfile::tempdir().unwrap();
    let trap = TcpListener::bind("127.0.0.1:0").unwrap();
    trap.set_nonblocking(true).unwrap();
    let list = allow_list(dir.path(), &[(trap.local_addr().unwrap().port(), "ssh")]);
    let missing = dir.path().join("no-such-dir").join("audit.jsonl");
    let out = aegisq(&["probe", "--allow-list", &list, "--audit-log", missing.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    #[cfg(unix)]
    {
        let target = dir.path().join("elsewhere");
        std::fs::write(&target, "").unwrap();
        let link = dir.path().join("link.jsonl");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let out = aegisq(&["probe", "--allow-list", &list, "--audit-log", link.to_str().unwrap()]);
        assert_eq!(out.status.code(), Some(2));
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "", "the link target was written");
    }
    std::thread::sleep(Duration::from_millis(100));
    assert!(trap.accept().is_err(), "a target was contacted without an audit log");
}

/// An SMTP server that does not offer STARTTLS: the run reports a warning
/// and a `failed` audit line, makes no finding, and exits 0 (a target that
/// fails is not a gate), also with `--fail-on`.
#[test]
fn a_refused_smtp_starttls_is_a_warning_and_fails_the_gate() {
    let dir = tempfile::tempdir().unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            s.set_read_timeout(Some(Duration::from_secs(5))).ok();
            let mut w = s.try_clone().unwrap();
            let _ = w.write_all(b"220 mx.test ESMTP\r\n");
            let mut r = BufReader::new(s);
            let mut line = String::new();
            if r.read_line(&mut line).is_ok() && line == "EHLO aegisq-probe\r\n" {
                let _ = w.write_all(b"250-mx.test\r\n250 PIPELINING\r\n");
            }
            let _ = r.read_line(&mut line);
        }
    });
    let list = allow_list(dir.path(), &[(port, "smtp-starttls")]);
    let log = dir.path().join("audit.jsonl");
    let out = aegisq(&["probe", "--allow-list", &list, "--format", "json", "--fail-on", "low", "--audit-log", log.to_str().unwrap()]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    let warning = format!("warning: smtp-starttls://127.0.0.1:{port} (127.0.0.1): STARTTLS refused: not advertised in the EHLO reply");
    assert!(err.contains(&warning), "{err}");
    let r: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(r["findings"].as_array().unwrap().is_empty());
    let lines = audit_lines(&log);
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[1]["outcome"], "failed");
    assert_eq!(lines[1]["address"], "127.0.0.1");
}

/// Servers that send terminal escapes, a line break and a bidirectional
/// override: none of it reaches a report, the terminal or the audit log
/// (U6-F2), and neither does a `USER` made of the same.
#[test]
fn hostile_server_text_is_clean_in_every_output() {
    use aegisq_core::untrusted::is_unsafe_char;
    let hostile = "x\u{1b}[31m\u{9b}2J\u{2028}\u{202e}<script>y";
    let talk = |first: Vec<u8>| {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut s in l.incoming().flatten() {
                s.set_read_timeout(Some(Duration::from_secs(5))).ok();
                let _ = s.write_all(&first);
                let _ = s.read(&mut [0u8; 256]);
            }
        });
        port
    };
    let ssh = talk(
        [format!("SSH-2.0-{hostile}\r\n").into_bytes(), kexinit("curve25519-sha256", "ssh-ed25519", "aes128-ctr", "hmac-sha1")].concat(),
    );
    let smtp = talk(format!("554 {hostile}\r\n").into_bytes());

    let dir = tempfile::tempdir().unwrap();
    let list = allow_list(dir.path(), &[(ssh, "ssh"), (smtp, "smtp-starttls")]);
    let names = ["json", "cbom", "sarif", "markdown", "audit-log"];
    let mut c = Command::new(env!("CARGO_BIN_EXE_aegisq"));
    c.env("USER", hostile).args(["probe", "--allow-list", &list, "--format", "text", "--min-priority", "info"]);
    for n in names {
        c.arg(format!("--{n}")).arg(dir.path().join(n));
    }
    let out = c.output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    let mut all = vec![("stdout", String::from_utf8(out.stdout).unwrap()), ("stderr", String::from_utf8(out.stderr).unwrap())];
    all.extend(names.map(|n| (n, std::fs::read_to_string(dir.path().join(n)).unwrap())));
    for (name, text) in &all {
        assert!(!text.contains(|c| c != '\n' && is_unsafe_char(c)), "{name}: {text:?}");
    }
    let of = |name: &str| &all.iter().find(|(n, _)| *n == name).unwrap().1;
    for name in ["stderr", "json", "audit-log"] {
        assert!(of(name).contains("<script>"), "{name} shows what the server said: {}", of(name));
    }
    assert!(!of("markdown").contains("<script>"), "markup is escaped: {}", of("markdown"));
    // Parsed, too: an escape sequence written as \\u001b would come back.
    for line in audit_lines(&dir.path().join("audit-log")) {
        for v in line.as_object().unwrap().values().filter_map(Value::as_str) {
            assert!(!v.contains(is_unsafe_char), "{v:?}");
        }
    }
}

/// A credential written where a host, port or proxy name belongs is not
/// repeated in the error (U6-F8).
#[test]
fn an_error_in_the_allow_list_does_not_repeat_its_values() {
    let dir = tempfile::tempdir().unwrap();
    let list = dir.path().join("allow.toml");
    for entry in [
        "host = \"tr0ub4dor hunter\"\nport = 443\nprotocol = \"tls\"",
        "host = \"a.example\"\nport = \"tr0ub4dor hunter\"\nprotocol = \"tls\"",
        "host = \"a.example\"\nport = 443\nprotocol = \"tr0ub4dor hunter\"",
        "host = \"a.example\"\nport = 443\nprotocol = \"tls\"\nproxy = \"tr0ub4dor hunter\"",
    ] {
        std::fs::write(&list, format!("[[target]]\n{entry}\n")).unwrap();
        let out = aegisq(&["probe", "--allow-list", list.to_str().unwrap()]);
        assert_eq!(out.status.code(), Some(2));
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("allow-list") && !err.contains("tr0ub4dor"), "{err}");
    }
}

// --- U6b-6: a target that could not be checked ---------------------------------------

/// `probe --fail-on` exited 0 when nothing could be checked. The flags are
/// those of `scan`.
#[test]
fn an_unchecked_target_fails_the_gate_as_an_incomplete_scan_does() {
    let dir = tempfile::tempdir().unwrap();
    let closed = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let good = fake_sshd("mlkem768x25519-sha256");
    let list = allow_list(dir.path(), &[(good, "ssh"), (closed, "tls")]);
    let checked = format!("ssh://127.0.0.1:{good}");
    let run = |more: &[&str]| {
        let out = aegisq(&[&["probe", "--allow-list", &list, "--format", "json"], more].concat());
        let report: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
        (out.status.code(), report, String::from_utf8(out.stderr).unwrap())
    };
    for (flags, code, outcome) in [
        (&[][..], 0, "not-gated"),
        (&["--fail-on", "critical"], 1, "tripped"),
        (&["--fail-on-incomplete"], 1, "tripped"),
        (&["--fail-on", "critical", "--allow-incomplete"], 0, "inconclusive"),
    ] {
        let (status, r, err) = run(flags);
        assert_eq!(status, Some(code), "{flags:?}: {err}");
        let c = &r["coverage"];
        assert_eq!((&c["complete"], &c["evidence_status"]), (&Value::from(false), &Value::from("inconclusive")), "{c}");
        assert_eq!(c["gate"]["outcome"], outcome, "{flags:?}: {c}");
        let failures = c["coverage_failures"].as_array().unwrap();
        assert_eq!(failures.len(), 1, "{c}");
        assert_eq!(failures[0]["kind"], "target-not-checked");
        assert!(failures[0]["detail"].as_str().unwrap().starts_with(&format!("tls://127.0.0.1:{closed}: ")), "{c}");
        assert!(err.contains("incomplete probe, the evidence is inconclusive"), "{err}");
    }
    // The control: every target checked, and the same gate passes.
    for flags in [&["--fail-on", "critical"][..], &["--fail-on-incomplete"]] {
        let (status, r, err) = run(&[flags, &[&checked]].concat());
        assert_eq!(status, Some(0), "{err}");
        assert_eq!(r["coverage"]["gate"]["outcome"], "passed-for-declared-scope", "{}", r["coverage"]);
    }
    // A finding still fails an advisory run.
    assert_eq!(run(&["--fail-on", "info", "--allow-incomplete"]).0, Some(1));
    // Advisory without a gate, and both at once, are refused as in `scan`.
    assert_eq!(run(&["--allow-incomplete"]).0, Some(2));
    assert_eq!(run(&["--fail-on", "low", "--allow-incomplete", "--fail-on-incomplete"]).0, Some(2));
    // Every format says it.
    for format in ["text", "markdown", "sarif", "cbom"] {
        let out = aegisq(&["probe", "--allow-list", &list, "--format", format]);
        let shown = String::from_utf8(out.stdout).unwrap();
        // Markdown escapes the first colon.
        assert!(shown.contains(&format!("//127.0.0.1:{closed}: ")) && shown.contains("nconclusive"), "{format}: {shown}");
    }
}

/// `diff` called everything resolved about a target that the later probe did
/// not reach, or was not asked about.
#[test]
fn diff_does_not_call_an_unchecked_target_resolved() {
    let dir = tempfile::tempdir().unwrap();
    let path = |n: &str| dir.path().join(n).to_str().unwrap().to_string();
    let (a, b) = (fake_sshd("curve25519-sha256"), fake_sshd("curve25519-sha256"));
    let probe = |entries: &[(u16, &str)], name: &str| {
        let list = allow_list(dir.path(), entries);
        let (json, cbom) = (path(&format!("{name}.json")), path(&format!("{name}.cbom.json")));
        let out = aegisq(&["probe", "--allow-list", &list, "--json", &json, "--cbom", &cbom]);
        assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    };
    probe(&[(a, "ssh"), (b, "ssh")], "both");
    probe(&[(a, "ssh")], "one");
    let gone = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    // The same report as if b had been down.
    probe(&[(a, "ssh"), (gone, "ssh")], "down");
    for kind in ["json", "cbom.json"] {
        let down = std::fs::read_to_string(path(&format!("down.{kind}"))).unwrap();
        std::fs::write(path(&format!("down.{kind}")), down.replace(&gone.to_string(), &b.to_string())).unwrap();
        for after in ["one", "down"] {
            let args = ["diff", &path(&format!("both.{kind}")), &path(&format!("{after}.{kind}")), "--format", "json"];
            let out = aegisq(&args);
            let d: Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(d["counts"]["resolved"], 0, "{kind} {after}: {d}");
            let said = format!(
                "not counted as resolved, because it does not show that their probe targets were checked in full: ssh://127.0.0.1:{b}."
            );
            assert!(d["warnings"].as_array().unwrap().iter().any(|w| w.as_str().unwrap().contains(&said)), "{kind} {after}: {d}");
            // Fewer targets are a smaller scope (U78b-4).
            assert!(d["scope_reduced"].as_array().unwrap().len() == 1, "{kind} {after}: {d}");
            let gated = aegisq(&[&args[..], &["--fail-on-new", "low"]].concat());
            assert_eq!(gated.status.code(), Some(1), "{kind} {after}");
            let accepted = aegisq(&[&args[..], &["--fail-on-new", "low", "--allow-incomplete"]].concat());
            assert_eq!(accepted.status.code(), Some(0), "{kind} {after}");
        }
    }
    // The control: b was checked, and its classical key exchange is gone.
    let hybrid = fake_sshd("mlkem768x25519-sha256");
    probe(&[(a, "ssh"), (hybrid, "ssh")], "migrated");
    let migrated = std::fs::read_to_string(path("migrated.json")).unwrap();
    std::fs::write(path("migrated.json"), migrated.replace(&hybrid.to_string(), &b.to_string())).unwrap();
    let out = aegisq(&["diff", &path("both.json"), &path("migrated.json"), "--format", "json"]);
    let d: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(d["counts"]["resolved"], 1, "{d}");
    assert!(d["warnings"].as_array().unwrap().is_empty(), "{d}");
}
