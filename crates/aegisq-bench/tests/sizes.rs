//! `aegisq bench sizes`: the published size table agrees with what the
//! providers really output, a provider that disagrees (or cannot answer) is
//! never counted as agreeing, and the TLS handshake byte counts move by
//! exactly the key-share sizes when a post-quantum group is used.

use aegisq_bench::kat::Verdict;
use aegisq_bench::measure::{self, Counting, Quantity};
use aegisq_bench::provider::{Answer, DsaParam, KemParam, Provider, SignInput, SlhParam, SlhSignInput};
use aegisq_bench::providers::rustcrypto::RustCrypto;
use aegisq_core::sizes;
use std::collections::BTreeSet;
use std::io::{Read, Write};

#[test]
fn every_provider_output_agrees_with_the_published_table() {
    let checks = measure::provider_checks();
    let fails: Vec<_> = checks.iter().filter(|c| matches!(c.verdict, Verdict::Fail(_))).collect();
    assert!(fails.is_empty(), "{fails:#?}");

    // Every parameter set and quantity in the table is checked against
    // RustCrypto, which exposes all three schemes.
    let rc: BTreeSet<_> =
        checks.iter().filter(|c| c.provider == "rustcrypto" && c.verdict == Verdict::Pass).map(|c| (c.parameter_set, c.quantity)).collect();
    for p in sizes::all() {
        for q in Quantity::ALL {
            if q.published(p).is_some() {
                assert!(rc.contains(&(p.name, q)), "rustcrypto: {} {q:?} not checked", p.name);
            }
        }
    }

    // aws-lc-rs has ML-KEM and ML-DSA but no SLH-DSA: those rows are
    // skipped with the reason, and never pass.
    let aws = |f: &dyn Fn(&Verdict) -> bool, prefix: &str| {
        checks.iter().filter(|c| c.provider == "aws-lc-rs" && c.parameter_set.starts_with(prefix) && f(&c.verdict)).count()
    };
    assert_eq!(aws(&|v| *v == Verdict::Pass, "ML-KEM-"), 3 * 4);
    assert_eq!(aws(&|v| *v == Verdict::Pass, "ML-DSA-"), 3 * 3);
    assert_eq!(aws(&|v| *v == Verdict::Pass, "SLH-DSA-"), 0);
    assert_eq!(aws(&|v| *v == Verdict::Skip("not exposed by aws-lc-rs 1.19".into()), "SLH-DSA-"), 12 * 3);
}

/// A provider whose every output is one byte off, or that answers nothing.
struct Wrong;

impl Provider for Wrong {
    fn name(&self) -> &'static str {
        "wrong"
    }
    fn about(&self) -> &'static str {
        "negative control"
    }
    fn ml_kem_keygen(&self, p: KemParam, d: &[u8], z: &[u8]) -> Answer<(Vec<u8>, Vec<u8>)> {
        match RustCrypto.ml_kem_keygen(p, d, z) {
            Answer::Value((mut ek, mut dk)) => {
                ek.push(0);
                dk.push(0);
                Answer::Value((ek, dk))
            }
            other => other,
        }
    }
    fn ml_kem_encaps(&self, p: KemParam, ek: &[u8], m: &[u8]) -> Answer<(Vec<u8>, Vec<u8>)> {
        // Encapsulate with the real key (the control lengthened it), then
        // shorten the ciphertext and the shared secret.
        match RustCrypto.ml_kem_encaps(p, &ek[..ek.len() - 1], m) {
            Answer::Value((mut c, mut k)) => {
                c.pop();
                k.pop();
                Answer::Value((c, k))
            }
            other => other,
        }
    }
    fn ml_dsa_keygen(&self, _: DsaParam, _: &[u8]) -> Answer<(Vec<u8>, Vec<u8>)> {
        Answer::Rejected("refused".into())
    }
    fn ml_dsa_sign(&self, _: DsaParam, _: &SignInput<'_>) -> Answer<Vec<u8>> {
        Answer::Value(vec![0; 10])
    }
    fn slh_dsa_keygen(&self, _: SlhParam, _: &[u8], _: &[u8], _: &[u8]) -> Answer<(Vec<u8>, Vec<u8>)> {
        Answer::Unsupported("not here".into())
    }
    fn slh_dsa_sign(&self, _: SlhParam, _: &SlhSignInput<'_>) -> Answer<Vec<u8>> {
        Answer::Value(vec![0; 7856])
    }
}

#[test]
fn negative_control_wrong_or_missing_lengths_never_agree() {
    let checks = measure::check_provider(&Wrong);
    assert!(!checks.is_empty());
    assert!(checks.iter().all(|c| c.verdict != Verdict::Pass), "{checks:#?}");
    let verdict = |set: &str, q: Quantity| checks.iter().find(|c| c.parameter_set == set && c.quantity == q).map(|c| c.verdict.clone());
    // Lengthened keys, shortened ciphertext and shared secret: differ.
    assert!(matches!(verdict("ML-KEM-768", Quantity::PublicKey), Some(Verdict::Fail(d)) if d.contains("1185")));
    assert!(matches!(verdict("ML-KEM-768", Quantity::SecretKey), Some(Verdict::Fail(d)) if d.contains("2401")));
    assert!(matches!(verdict("ML-KEM-768", Quantity::Ciphertext), Some(Verdict::Fail(d)) if d.contains("1087")));
    assert!(matches!(verdict("ML-KEM-768", Quantity::SharedSecret), Some(Verdict::Fail(d)) if d.contains("31")));
    // A rejected key generation fails its rows and the signature row, even
    // though `ml_dsa_sign` would answer: no signing without a key.
    assert!(matches!(verdict("ML-DSA-65", Quantity::SecretKey), Some(Verdict::Fail(_))));
    assert!(matches!(verdict("ML-DSA-65", Quantity::Signature), Some(Verdict::Fail(_))));
    // Unsupported key generation: every SLH-DSA row skipped with the reason.
    assert_eq!(verdict("SLH-DSA-SHA2-128s", Quantity::Signature), Some(Verdict::Skip("not here".into())));
    // The default trait answers (unsupported) are skips, not passes.
    let base = measure::check_provider(&NothingImplemented);
    assert!(base.iter().all(|c| matches!(c.verdict, Verdict::Skip(_))), "{base:#?}");
}

struct NothingImplemented;

impl Provider for NothingImplemented {
    fn name(&self) -> &'static str {
        "nothing"
    }
    fn about(&self) -> &'static str {
        "every operation unsupported"
    }
}

#[test]
fn counting_wrapper_counts_both_directions() {
    let mut pipe = Counting::new(std::collections::VecDeque::new());
    pipe.write_all(b"hello, ").unwrap();
    pipe.write_all(b"world").unwrap();
    let mut got = [0u8; 5];
    pipe.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"hello");
    assert_eq!((pipe.written(), pipe.read()), (12, 5));
}

fn handshake(group: &str) -> measure::HandshakeSizes {
    let hs = measure::handshakes();
    let r = hs.iter().find(|h| h.group == group).unwrap_or_else(|| panic!("{group} not measured"));
    assert_eq!(r.verdict, Verdict::Pass, "{group}");
    r.sizes.clone().unwrap()
}

#[test]
fn every_group_completes_a_handshake_and_negotiates_itself() {
    let hs = measure::handshakes();
    let groups: Vec<_> = hs.iter().map(|h| h.group.as_str()).collect();
    assert_eq!(groups, ["X25519", "secp256r1", "X25519MLKEM768", "SecP256r1MLKEM768", "MLKEM768", "MLKEM1024"]);
    for h in &hs {
        assert_eq!(h.verdict, Verdict::Pass, "{}", h.group);
        let s = h.sizes.as_ref().unwrap();
        assert_eq!(s.negotiated, h.group);
        assert!(s.client_hello < s.client_to_server && s.server_hello < s.server_to_client, "{s:?}");
        assert_eq!(s.total, s.client_to_server + s.server_to_client);
    }
}

#[test]
fn handshake_bytes_are_deterministic() {
    let a: Vec<_> = measure::handshakes().into_iter().map(|h| h.sizes).collect();
    let b: Vec<_> = measure::handshakes().into_iter().map(|h| h.sizes).collect();
    assert_eq!(a, b);
}

/// The 04-08 invariants: the X25519MLKEM768 ClientHello is at least
/// ek(ML-KEM-768) = 1184 bytes larger than the X25519 one, and the MLKEM768
/// ServerHello grows by ct(ML-KEM-768) = 1088 bytes minus the 32-byte X25519
/// share it replaces. Everything else in the hello messages is the same, so
/// the growth is exactly the key-share growth, for every group.
#[test]
fn hello_messages_grow_by_exactly_the_key_share() {
    let ek768 = sizes::lookup("ML-KEM-768").unwrap().public_key;
    let ct768 = sizes::lookup("ML-KEM-768").unwrap().ciphertext.unwrap();
    let x = handshake("X25519");
    let hybrid = handshake("X25519MLKEM768");
    assert!(hybrid.client_hello >= x.client_hello + ek768, "{} vs {}", hybrid.client_hello, x.client_hello);
    let pure = handshake("MLKEM768");
    assert!(pure.server_hello >= x.server_hello + ct768 - 32, "{} vs {}", pure.server_hello, x.server_hello);
    assert!(pure.server_hello >= ct768);

    for h in measure::handshakes() {
        let s = h.sizes.unwrap();
        assert_eq!(s.client_hello - x.client_hello, s.client_key_share - x.client_key_share, "{}", h.group);
        assert_eq!(s.server_hello - x.server_hello, s.server_key_share - x.server_key_share, "{}", h.group);
    }
}

#[test]
fn key_shares_follow_the_published_sizes() {
    let kem = |n: &str| sizes::lookup(n).unwrap();
    let shares: Vec<_> = measure::handshakes().iter().map(|h| h.sizes.as_ref().map(|s| (s.client_key_share, s.server_key_share))).collect();
    let (k768, k1024) = (kem("ML-KEM-768"), kem("ML-KEM-1024"));
    let (ek, ct) = (k768.public_key, k768.ciphertext.unwrap());
    assert_eq!(
        shares,
        [
            Some((32, 32)),
            Some((65, 65)),
            Some((ek + 32, ct + 32)),
            Some((65 + ek, 65 + ct)),
            Some((ek, ct)),
            Some((k1024.public_key, k1024.ciphertext.unwrap())),
        ]
    );
}

#[test]
fn report_is_labelled_capacity_planning_and_carries_schema_version() {
    let report = measure::run();
    let doc: serde_json::Value = serde_json::from_str(&report.to_json()).unwrap();
    assert_eq!(doc["format"], "aegisq-bench-sizes/1");
    assert_eq!(doc["schema_version"], "1");
    assert!(doc["note"].as_str().unwrap().contains("capacity-planning data, not a security property"));
    assert_eq!(doc["parameter_sets"].as_array().unwrap().len(), 18);
    assert_eq!(doc["totals"]["fail"], 0);
    assert_eq!(doc["handshake"]["results"].as_array().unwrap().len(), 6);
    // No timing in the report: it is the same on every run.
    assert_eq!(report.to_json(), measure::run().to_json());

    let text = measure::render_text(&report);
    assert!(text.contains("capacity-planning data, not a security property"), "{text}");
    assert!(text.contains("X25519MLKEM768") && text.contains("SLH-DSA-SHAKE-256f"), "{text}");
    for out in [report.to_json(), text] {
        assert!(!out.contains("PRIVATE KEY"), "the loopback server's key must never be emitted");
    }
}
