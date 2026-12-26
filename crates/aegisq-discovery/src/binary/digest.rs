//! The one place the discovery crate computes digests: checking a container
//! image layer against the digest its manifest names (code review of
//! 2026-12-14, AQ-09), and telling long file names in an archive apart by
//! something short (`names.rs`). The repository self-scan in
//! `crates/aegisq-cli/tests/syntax_cases_rust.rs` expects exactly these
//! uses of SHA-256 and SHA-512 and no other crypto API call in the crate.

/// The lowercase hex digest of `bytes` for an OCI digest algorithm, or
/// `None` for an algorithm AegisQ does not check.
pub(crate) fn hex(alg: &str, bytes: &[u8]) -> Option<String> {
    use sha2::Digest;
    let raw: Vec<u8> = match alg {
        "sha256" => sha2::Sha256::digest(bytes).to_vec(),
        "sha512" => sha2::Sha512::digest(bytes).to_vec(),
        _ => return None,
    };
    Some(raw.iter().map(|b| format!("{b:02x}")).collect())
}
