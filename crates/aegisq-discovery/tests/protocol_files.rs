//! Configuration files of TLS and SSH in a scan: the directory says what a
//! file is, and a setting that is not read shows in the coverage (C1b-1,
//! C1b-3 and C1b-9 of the review of 2026-12-24).

use aegisq_discovery::{scan, ScanOptions, ScanResult};
use std::fs;

fn scan_of(files: &[(&str, &str)]) -> ScanResult {
    let dir = tempfile::tempdir().unwrap();
    for (path, text) in files {
        let path = dir.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    scan(dir.path(), &ScanOptions::default()).unwrap()
}

fn names(r: &ScanResult) -> Vec<&str> {
    r.findings.iter().filter_map(|f| f.algorithm.as_ref()).map(|a| a.name.as_str()).collect()
}

#[test]
fn files_of_an_ssh_directory_are_read_as_ssh() {
    let text = "KexAlgorithms diffie-hellman-group1-sha1\nCiphers 3des-cbc\nMACs hmac-md5\n";
    for path in ["etc/ssh/sshd_config.d/50-legacy.conf", "etc/ssh/ssh_config.d/50-legacy.conf", "home/user/.ssh/config"] {
        let r = scan_of(&[(path, text)]);
        for want in ["FFDH-1024", "3DES", "HMAC-MD5"] {
            assert!(names(&r).contains(&want), "{path}: {:?}", names(&r));
        }
        assert_eq!((r.stats.skipped_unreadable, r.stats.by_kind.get("config.ssh")), (0, Some(&1)), "{path}");
    }
}

#[test]
fn a_setting_that_is_not_read_makes_the_scan_incomplete() {
    let secret = "hunter2-not-a-real-secret";
    let r = scan_of(&[("nginx.conf", &format!("ssl_certificate a;\nserver {{ ssl_new_ciphers {secret}; ssl_protocols TLSv1.2; }}\n"))]);
    assert_eq!(r.stats.skipped_unreadable, 1);
    let warning = r.warnings.iter().find(|w| w.contains("not analysed")).expect("a warning");
    assert!(warning.contains("1 setting(s)") && warning.contains("line 2") && !warning.contains(secret), "{warning}");
    // Negative: everything in this file is read.
    let r = scan_of(&[("nginx.conf", "ssl_certificate a;\nssl_prefer_server_ciphers on;\nssl_protocols TLSv1.2;\n")]);
    assert_eq!((r.stats.skipped_unreadable, r.warnings.len()), (0, 0), "{:?}", r.warnings);
}
