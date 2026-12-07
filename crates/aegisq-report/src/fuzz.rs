//! Fuzz entry points (not part of the library API).
//!
//! Each function takes arbitrary bytes, runs one parser of untrusted input
//! and checks the invariants that must hold for every input; a violation
//! panics, which libFuzzer reports as a crash. The cargo-fuzz targets in
//! `fuzz/` call these, and `crates/aegisq-cli/tests/fuzz_corpus.rs` replays
//! the committed corpora through them on stable Rust.

use crate::cbom_in;
use crate::diff::{self, Change, Snapshot};

#[cfg(feature = "signing")]
mod signing;
#[cfg(feature = "signing")]
pub use signing::{fuzz_allowed_signers, fuzz_attest_verify};

/// What `aegisq diff` and `policy check` print about a snapshot: the diff of
/// the snapshot with itself in every format, and its findings as JSON.
fn rendered(s: &Snapshot) -> String {
    let d = diff::diff(s, s, true);
    for c in [Change::New, Change::Worsened, Change::Unsuppressed, Change::Suppressed, Change::Improved, Change::Resolved] {
        assert_eq!(d.count(c), 0, "a snapshot compared with itself shows {} findings", c.label());
    }
    let findings = serde_json::to_string(&s.findings).expect("findings serialise");
    [d.to_json(), diff::to_text(&d), diff::to_markdown(&d), findings].join("\n")
}

/// `Snapshot::from_json` (a native JSON report, as `aegisq diff` and `policy
/// check` read it) and `Snapshot::from_bytes`, which tells a report from a
/// CBOM by content. A snapshot compared with itself shows no change.
pub fn fuzz_snapshot_json(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(s) = Snapshot::from_json(text) {
            rendered(&s);
        }
    }
    if let Ok(s) = Snapshot::from_bytes(data) {
        rendered(&s);
    }
}

/// Strings that look like key bytes (16 or more base64 characters) in a
/// `relatedCryptoMaterialProperties.value` of the input, each occurring once
/// in the input, so that seeing one in the output means it was copied from
/// that field.
fn material_values(data: &[u8]) -> Vec<String> {
    fn walk(v: &serde_json::Value, out: &mut Vec<String>) {
        match v {
            serde_json::Value::Object(m) => {
                if let Some(serde_json::Value::String(s)) = m.get("relatedCryptoMaterialProperties").and_then(|r| r.get("value")) {
                    out.push(s.clone());
                }
                m.values().for_each(|x| walk(x, out));
            }
            serde_json::Value::Array(a) => a.iter().for_each(|x| walk(x, out)),
            _ => {}
        }
    }
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(data) else { return Vec::new() };
    let mut out = Vec::new();
    walk(&v, &mut out);
    let text = String::from_utf8_lossy(data);
    out.retain(|s| {
        s.len() >= 16 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b)) && text.matches(s.as_str()).count() == 1
    });
    out
}

/// `cbom_in::read`: a CycloneDX 1.6 CBOM from any tool. A snapshot compared
/// with itself shows no change, and no key-material `value` reaches any
/// output.
pub fn fuzz_cbom_in(data: &[u8]) {
    let Ok(s) = cbom_in::read(data) else { return };
    let out = rendered(&s);
    for v in material_values(data) {
        assert!(!out.contains(&v), "relatedCryptoMaterialProperties.value {v:?} reached the output");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_points_accept_empty_and_arbitrary_input() {
        for data in [&b""[..], b"\xff", b"{}", b"[]", br#"{"bomFormat":"CycloneDX","specVersion":"1.6"}"#] {
            fuzz_snapshot_json(data);
            fuzz_cbom_in(data);
        }
    }

    #[test]
    fn material_values_finds_only_unique_key_like_values() {
        let cbom = br#"{"components":[{"cryptoProperties":{"relatedCryptoMaterialProperties":{"value":"MIIEowIBAAKCAQEA7bq9"}}},
            {"cryptoProperties":{"relatedCryptoMaterialProperties":{"value":"short"}}}],
            "properties":[{"name":"x","value":"MIIEowIBAAKCAQEAzzzz"}]}"#;
        assert_eq!(material_values(cbom), ["MIIEowIBAAKCAQEA7bq9"]);
    }

    #[test]
    fn the_examples_hold_the_invariants() {
        for rel in ["../../examples/cbom/other-tool.cdx.json", "../../tests/compat/v0.4.0/simulated-bank.cdx.json"] {
            let data = std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(rel)).unwrap();
            assert!(cbom_in::read(&data).is_ok(), "{rel}");
            fuzz_cbom_in(&data);
            fuzz_snapshot_json(&data);
        }
    }
}
