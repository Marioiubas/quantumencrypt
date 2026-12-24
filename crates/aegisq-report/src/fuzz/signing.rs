//! Fuzz entry points for the parsers of `experimental-signing` (feature
//! `signing`): the allowed-signers file, statements and SSHSIG signatures.

use crate::attest::{self, AllowedSigners, NAMESPACE};
use ssh_key::{Algorithm, EcdsaCurve, SshSig};

// TEST ONLY fixtures (crates/aegisq-cli/tests/fixtures/signing/README.md):
// public keys, two reports, a statement and their valid signatures. The
// private keys were deleted after signing them.
const FIXTURE_SIGNERS: &[u8] = include_bytes!("../../../aegisq-cli/tests/fixtures/signing/allowed_signers");
const BEFORE: &[u8] = include_bytes!("../../../aegisq-cli/tests/fixtures/signing/before.json");
const BEFORE_SIG: &[u8] = include_bytes!("../../../aegisq-cli/tests/fixtures/signing/before.json.sig");
const AFTER: &[u8] = include_bytes!("../../../aegisq-cli/tests/fixtures/signing/after.json");
const AFTER_SIG: &[u8] = include_bytes!("../../../aegisq-cli/tests/fixtures/signing/after.json.sig");
const STATEMENT: &[u8] = include_bytes!("../../../aegisq-cli/tests/fixtures/signing/before.statement.json");
const STATEMENT_SIG: &[u8] = include_bytes!("../../../aegisq-cli/tests/fixtures/signing/before.statement.json.sig");

/// Text that reaches a terminal or a CI log: no control characters, and
/// bounded.
fn printable(what: &str, s: &str, max_chars: usize) {
    assert!(!s.chars().any(aegisq_core::untrusted::is_unsafe_char), "{what} has characters that are not visible: {s:?}");
    assert!(s.chars().count() <= max_chars, "{what} is longer than {max_chars} characters: {s:?}");
}

/// The fields of an accepted entry, checked apart from the parser's own
/// handling. The principals are those of the entry, and hold no quote but a
/// pair around them all. The options are either none, or exactly one `namespaces` option (its
/// name compared without case, as OpenSSH does) whose value is a quoted list
/// of exact names, no patterns, that names [`NAMESPACE`] exactly (with case,
/// as OpenSSH matches it).
fn options_allow_exactly_our_namespace(line: &str, principals: &[String]) {
    let fields = attest::Fields::of(line).expect("an accepted line splits");
    let listed = principals.join(",");
    assert!(fields.principals == listed || fields.principals == format!("\"{listed}\""), "other principals than the line's: {line:?}");
    assert!(!listed.contains(['"', ' ', '\t', '\\']), "principals that another reader may split: {line:?}");
    let Some(options) = fields.options else { return };
    let mut seen = 0;
    for opt in attest::split_options(options).expect("accepted options split") {
        let (name, value) = opt.split_once('=').unwrap_or((opt, ""));
        assert!(name.eq_ignore_ascii_case("namespaces"), "an entry with option {name:?} was accepted: {line:?}");
        seen += 1;
        let list = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')).expect("namespaces is a quoted list");
        let names: Vec<&str> = list.split(',').collect();
        assert!(
            names.iter().all(|n| !n.is_empty() && !n.contains(char::is_whitespace) && !n.contains(['*', '?', '!'])),
            "a namespace pattern was accepted: {line:?}"
        );
        assert!(names.contains(&NAMESPACE), "an entry whose namespaces do not name {NAMESPACE} exactly was accepted: {line:?}");
    }
    assert_eq!(seen, 1, "namespaces given more than once: {line:?}");
}

/// `AllowedSigners::parse`: an OpenSSH allowed-signers file, as `aegisq
/// verify --allowed-signers` and `diff --require-signed` read it. Every
/// accepted entry has non-empty principals, an Ed25519 or ECDSA P-256 key,
/// and no options or an exact `namespaces` list naming [`NAMESPACE`]; there
/// is at most one entry per line, in line order; errors name a line, never
/// its content, and are printable.
pub fn fuzz_allowed_signers(data: &[u8]) {
    let signers = match AllowedSigners::parse(data) {
        Ok(s) => s,
        Err(e) => {
            printable("an allowed-signers error", &e, 200);
            assert!(e.starts_with("allowed-signers line ") || e.starts_with("the allowed-signers file "), "{e}");
            return;
        }
    };
    assert!(signers.entries.len() <= attest::MAX_ENTRIES);
    let text = std::str::from_utf8(data).expect("an accepted file is UTF-8");
    let lines: Vec<&str> = text.lines().collect();
    let mut last = 0;
    for e in &signers.entries {
        assert!(e.line > last && e.line <= lines.len(), "entry lines are distinct and in order");
        last = e.line;
        assert!((1..=attest::MAX_PRINCIPALS).contains(&e.principals.len()), "{} principals", e.principals.len());
        for p in &e.principals {
            assert!(attest::check_principal(p).is_ok(), "principal {p:?}");
        }
        assert!(
            matches!(e.key.algorithm(), Algorithm::Ed25519 | Algorithm::Ecdsa { curve: EcdsaCurve::NistP256 }),
            "an entry with a {:?} key was accepted",
            e.key.algorithm()
        );
        options_allow_exactly_our_namespace(lines[e.line - 1], &e.principals);
    }
}

fn fixture_signers() -> AllowedSigners {
    AllowedSigners::parse(FIXTURE_SIGNERS).expect("the fixture allowed-signers file parses")
}

/// The principals of the allowed-signers fixture.
const ALICE: &str = "alice@example.test";
const BOB: &str = "bob@example.test";

/// Verify `sig` over `message` for each fixture principal. A signature that
/// verifies must be `valid`, the committed signature over that message
/// (compared decoded, so another armour of the same signature counts as the
/// same), and for `signer` alone.
fn verify_only_committed(message: &[u8], sig: &[u8], valid: &[u8], signer: &str, signers: &AllowedSigners) -> bool {
    let other = if signer == ALICE { BOB } else { ALICE };
    assert!(attest::verify_sshsig(message, sig, signers, other).is_err(), "verified for a principal that did not sign");
    match attest::verify_sshsig(message, sig, signers, signer) {
        Ok(v) => {
            let got = SshSig::from_pem(sig).expect("a verified signature decodes");
            let want = SshSig::from_pem(valid).expect("the committed signature decodes");
            assert_eq!(got, want, "a signature other than the committed one verified");
            printable("a verified signature", &v.to_string(), 600);
            true
        }
        Err(e) => {
            printable("a verification error", &e, 300);
            false
        }
    }
}

/// An accepted statement: UTF-8, and read by `serde_json`'s own types, which
/// keep the last of two equal keys, it has one subject, whose only digest is
/// `digest`, and no part of a DSSE envelope. It has
/// as many keys as the text, so none was repeated. (A value cannot
/// hold numbers beyond `f64`; those statements are checked for UTF-8 only.)
fn accepted_statement_names(statement: &[u8], digest: &str) {
    let text = std::str::from_utf8(statement).expect("an accepted statement is UTF-8");
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else { return };
    assert_eq!(v["subject"].as_array().map(Vec::len), Some(1), "a statement without exactly one subject was accepted");
    assert_eq!(v["subject"][0]["digest"], serde_json::json!({ "sha256": digest }), "a statement about something else was accepted");
    assert!(v.get("payload").is_none(), "a DSSE envelope was accepted");
    fn keys(v: &serde_json::Value) -> usize {
        match v {
            serde_json::Value::Object(o) => o.values().map(|v| 1 + keys(v)).sum(),
            serde_json::Value::Array(a) => a.iter().map(keys).sum(),
            _ => 0,
        }
    }
    // Outside strings, JSON has a colon after each key and nowhere else.
    let (mut in_string, mut escaped, mut colons) = (false, false, 0);
    for c in text.chars() {
        match c {
            _ if escaped => escaped = false,
            '\\' if in_string => escaped = true,
            '"' => in_string = !in_string,
            ':' if !in_string => colons += 1,
            _ => {}
        }
    }
    assert_eq!(keys(&v), colons, "a statement with a repeated key was accepted");
}

/// `check_statement` and `verify_sshsig` (the SSHSIG verifier) on arbitrary
/// statement and signature bytes, against the committed TEST ONLY allowed
/// signers and reports. The first byte picks the case: 0, a signature over
/// `before.json` (whose signer has an Ed25519 key); 1, a signature over
/// `after.json` (ECDSA P-256); 2, a statement about `before.json` and a
/// signature over it, the statement's length in the next two bytes (big
/// endian). Nothing verifies but a committed valid signature over its own
/// message, and for its own signer; a statement is accepted only if it has
/// one reading, which names the report's digest and nothing else; errors are printable and bounded.
pub fn fuzz_attest_verify(data: &[u8]) {
    let Some((&case, rest)) = data.split_first() else { return };
    let signers = fixture_signers();
    match case % 3 {
        0 => {
            verify_only_committed(BEFORE, rest, BEFORE_SIG, ALICE, &signers);
        }
        1 => {
            verify_only_committed(AFTER, rest, AFTER_SIG, BOB, &signers);
        }
        _ => {
            let Some((len, rest)) = rest.split_first_chunk::<2>() else { return };
            let len = usize::from(u16::from_be_bytes(*len)).min(rest.len());
            let (statement, sig) = rest.split_at(len);
            let digest = attest::sha256_hex(BEFORE);
            match attest::check_statement(statement, BEFORE, &digest) {
                Ok(_) => accepted_statement_names(statement, &digest),
                Err(e) => printable("a statement error", &e, 300),
            }
            if verify_only_committed(statement, sig, STATEMENT_SIG, ALICE, &signers) {
                assert_eq!(statement, STATEMENT, "a signature verified over a statement other than the committed one");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_points_accept_empty_and_arbitrary_input() {
        for data in [&b""[..], b"\x00", b"\x01", b"\x02", b"\x02\x00", b"\xff\xfe", b"a@x ssh-ed25519 AAAA"] {
            fuzz_allowed_signers(data);
            fuzz_attest_verify(data);
        }
    }

    #[test]
    fn the_fixtures_hold_the_invariants() {
        fuzz_allowed_signers(FIXTURE_SIGNERS);
        let signers = fixture_signers();
        assert_eq!(signers.entries.len(), 2);
        // The committed signatures verify, each over its own message, so the
        // target reaches the success path.
        assert!(attest::verify_sshsig(BEFORE, BEFORE_SIG, &signers, ALICE).is_ok());
        assert!(attest::verify_sshsig(AFTER, AFTER_SIG, &signers, BOB).is_ok());
        assert!(attest::verify_sshsig(STATEMENT, STATEMENT_SIG, &signers, ALICE).is_ok());
        accepted_statement_names(STATEMENT, &attest::sha256_hex(BEFORE));
        fuzz_attest_verify(&[&[0], BEFORE_SIG].concat());
        fuzz_attest_verify(&[&[1], AFTER_SIG].concat());
        let len = u16::try_from(STATEMENT.len()).unwrap().to_be_bytes();
        fuzz_attest_verify(&[&[2], &len[..], STATEMENT, STATEMENT_SIG].concat());
        // A valid signature over the other report verifies nothing.
        assert!(!verify_only_committed(BEFORE, AFTER_SIG, BEFORE_SIG, ALICE, &signers));
        assert!(!verify_only_committed(AFTER, BEFORE_SIG, AFTER_SIG, BOB, &signers));
    }

    #[test]
    #[should_panic(expected = "do not name aegisq-report exactly")]
    fn the_namespace_check_compares_with_case() {
        options_allow_exactly_our_namespace("a@x namespaces=\"AegisQ-Report\" ssh-ed25519 AAAA", &["a@x".into()]);
    }
}
