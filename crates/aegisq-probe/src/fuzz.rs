//! Fuzz entry points (not part of the library API).
//!
//! Each function takes arbitrary bytes, runs one parser of untrusted input
//! and checks the invariants that must hold for every input; a violation
//! panics, which libFuzzer reports as a crash. The cargo-fuzz targets in
//! `fuzz/` call these, and `crates/aegisq-cli/tests/fuzz_corpus.rs` replays
//! the committed corpora through them on stable Rust. Nothing here opens a
//! connection: the SSH target reads from the input bytes.

use crate::allow::{AllowList, Protocol, Target};
use crate::ssh;
use std::net::IpAddr;

/// What a server sends first, as `aegisq probe` reads it: the version banner
/// (after any pre-banner lines), then the unencrypted KEXINIT packet. Parsed
/// observations become findings; their text must hold no control characters
/// and every finding is located at the probed endpoint.
pub fn fuzz_ssh_server(data: &[u8]) {
    let Ok(k) = ssh::read_kexinit(&mut std::io::BufReader::new(data)) else { return };
    assert!(k.banner.starts_with("SSH-2.0-") || k.banner.starts_with("SSH-1.99-"), "accepted banner {:?}", k.banner);
    let t = Target::new(Protocol::Ssh, "fuzz.example", 22);
    for f in crate::ssh_findings(&t, &k) {
        assert_eq!(f.location.path, "ssh://fuzz.example:22");
        assert_eq!(f.location.line, None);
        for text in std::iter::once(&f.evidence).chain(&f.notes) {
            assert!(!text.chars().any(char::is_control), "control character in finding text: {text:?}");
        }
    }
}

/// A host the allow-list may hold: an IP address, or a host name of 1 to 253
/// characters in labels of letters, digits and inner hyphens. Never a
/// wildcard, range, URL or path.
fn exact_host(host: &str) -> bool {
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    (1..=253).contains(&host.len())
        && host.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
}

/// An address pin names one host: not unspecified, multicast or broadcast,
/// and the same address as the host when the host is itself one.
fn exact_pin(pin: IpAddr, host: &str) -> bool {
    let broadcast = matches!(pin, IpAddr::V4(v4) if v4.is_broadcast());
    !pin.is_unspecified() && !pin.is_multicast() && !broadcast && host.parse::<IpAddr>().map_or(true, |h| h == pin)
}

/// An environment variable name: letters, digits and `_`, not starting with
/// a digit, at most 128 bytes.
fn env_name(n: &str) -> bool {
    (1..=128).contains(&n.len())
        && !n.starts_with(|c: char| c.is_ascii_digit())
        && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// `AllowList::from_toml` (docs/ALLOWLIST.md). A list that loads names only
/// exact endpoints (one host, a non-zero port, no wildcard or range, a pin
/// that names one host); every proxy a target uses is one of the file's own
/// `[[proxy]]` entries and just as exact; credentials are only ever
/// environment variable names; no two targets share `protocol://host:port`;
/// and selecting an entry by its own name gives back exactly that entry.
pub fn fuzz_allow_list(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else { return };
    let Ok(list) = AllowList::from_toml(text) else { return };
    assert!(!list.targets.is_empty());
    assert_eq!(list.select(&[]).expect("an empty selection is every target"), list.targets);
    for p in &list.proxies {
        assert_ne!(p.port, 0, "proxy port 0 accepted");
        assert!(exact_host(&p.host), "proxy host {:?} is not one exact host", p.host);
        assert!(p.address.is_none_or(|a| exact_pin(a, &p.host)), "proxy pin {:?}", p.address);
        assert_eq!(p.username_env.is_some(), p.password_env.is_some(), "one credential variable without the other");
        for v in [&p.username_env, &p.password_env].into_iter().flatten() {
            assert!(env_name(v), "{v:?} is not an environment variable name");
        }
        assert_eq!(list.proxies.iter().filter(|q| q.name == p.name).count(), 1, "proxy {:?} defined twice", p.name);
    }
    for (i, t) in list.targets.iter().enumerate() {
        assert_ne!(t.port, 0, "port 0 accepted");
        assert!(exact_host(&t.host), "host {:?} is not one exact host", t.host);
        assert!(t.address.is_none_or(|a| exact_pin(a, &t.host)), "pin {:?} for {t}", t.address);
        if let Some(p) = &t.proxy {
            assert!(list.proxies.contains(p), "{t} uses a proxy that is not an entry of the list");
        }
        assert!(list.targets[..i].iter().all(|o| o.to_string() != t.to_string()), "{t} listed twice");
        assert_eq!(list.select(&[t.to_string()]).expect("a listed target"), std::slice::from_ref(t), "selecting {t}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_hosts() {
        for ok in ["bank.example", "10.0.0.1", "::1", "a-b.c"] {
            assert!(exact_host(ok), "{ok}");
        }
        for bad in ["", "*.bank.example", "10.0.0.0/24", "https://x", "a..b", "-a.b", "a b"] {
            assert!(!exact_host(bad), "{bad}");
        }
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(exact_pin(ip("192.0.2.1"), "a.example") && exact_pin(ip("192.0.2.1"), "192.0.2.1"));
        for (pin, host) in
            [("0.0.0.0", "a.example"), ("ff02::1", "a.example"), ("255.255.255.255", "a.example"), ("192.0.2.2", "192.0.2.1")]
        {
            assert!(!exact_pin(ip(pin), host), "{pin} for {host}");
        }
        assert!(env_name("AEGISQ_X") && !env_name("1X") && !env_name("A-B") && !env_name(""));
    }

    #[test]
    fn the_v2_seed_loads_with_pins_proxies_and_new_protocols() {
        let seed = include_str!("../../../fuzz/corpus/allow_list/seed-allow-list-v2.toml");
        let list = AllowList::from_toml(seed).unwrap();
        assert!(list.targets.iter().any(|t| t.address.is_some()));
        assert!(list.targets.iter().any(|t| t.proxy.is_some()));
        assert!(list.targets.iter().any(|t| t.protocol == Protocol::SmtpStarttls));
        fuzz_allow_list(seed.as_bytes());
    }

    #[test]
    fn entry_points_accept_empty_and_arbitrary_input() {
        for data in
            [&b""[..], b"\0", b"\xff", b"SSH-2.0-x\r\n\0\0\0\x05\x04\x14abcd", b"[[target]]\nhost=\"a\"\nport=1\nprotocol=\"ssh\"\n"]
        {
            fuzz_ssh_server(data);
            fuzz_allow_list(data);
        }
    }

    #[test]
    fn a_server_stream_with_a_kexinit_is_parsed() {
        let mut data = b"hello\r\nSSH-2.0-OpenSSH_9.9\r\n".to_vec();
        data.extend(ssh::tests::kexinit_packet(
            "mlkem768x25519-sha256,curve25519-sha256",
            "ssh-ed25519",
            "aes256-gcm@openssh.com",
            "hmac-sha2-256",
        ));
        let k = ssh::read_kexinit(&mut std::io::BufReader::new(&data[..])).unwrap();
        assert_eq!(k.banner, "SSH-2.0-OpenSSH_9.9");
        fuzz_ssh_server(&data);
    }
}
