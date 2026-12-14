//! Allow-list size and work limits (code review of 2026-12-14, AQ-13): the
//! file, its targets and proxies are capped, and duplicate checks and
//! request matching take time linear in the entries, not quadratic. 8,000
//! entries used to take 8.4 s to load and 32,000 took 152 s.

use aegisq_probe::allow::{AllowList, AllowListError, MAX_ALLOW_LIST_BYTES, MAX_PROXIES, MAX_TARGETS};
use std::time::{Duration, Instant};

fn targets(n: usize) -> String {
    (0..n).map(|i| format!("[[target]]\nhost = \"h{i}.example\"\nport = 443\nprotocol = \"tls\"\n")).collect()
}

#[test]
fn more_targets_than_the_cap_are_refused() {
    let err = AllowList::from_toml(&targets(MAX_TARGETS + 1)).unwrap_err();
    assert!(matches!(err, AllowListError::Parse(_)), "{err}");
    assert!(err.to_string().contains(&format!("more than {MAX_TARGETS} targets")), "{err}");
}

#[test]
fn more_proxies_than_the_cap_are_refused() {
    let mut text = targets(1);
    for i in 0..=MAX_PROXIES {
        text.push_str(&format!("[[proxy]]\nname = \"p{i}\"\nprotocol = \"socks5\"\nhost = \"10.0.0.1\"\nport = 1080\n"));
    }
    let err = AllowList::from_toml(&text).unwrap_err();
    assert!(err.to_string().contains(&format!("more than {MAX_PROXIES} proxies")), "{err}");
}

#[test]
fn a_file_over_the_cap_is_refused_before_it_is_parsed() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("allow.toml");
    let mut text = targets(1);
    text.push_str(&"# padding\n".repeat(MAX_ALLOW_LIST_BYTES / 10 + 1));
    std::fs::write(&p, text).unwrap();
    let err = AllowList::from_file(&p).unwrap_err();
    assert!(err.to_string().contains("larger than"), "{err}");
}

#[test]
fn loading_and_matching_the_largest_list_is_quick() {
    let text = targets(MAX_TARGETS);
    let requests: Vec<String> = (0..MAX_TARGETS).rev().map(|i| format!("h{i}.example:443")).collect();
    let started = Instant::now();
    let list = AllowList::from_toml(&text).unwrap();
    let chosen = list.select(&requests).unwrap();
    assert_eq!(chosen.len(), MAX_TARGETS);
    assert_eq!(chosen[0].host, format!("h{}.example", MAX_TARGETS - 1), "requests keep their order");
    assert!(list.unlisted(&requests).is_empty());
    let took = started.elapsed();
    assert!(took < Duration::from_secs(2), "{took:?}");
}
