//! Tamper-evident reports (feature `signing`, behind the CLI's non-default
//! `experimental-signing`). **UNREVIEWED**: this is G-CRYPTO code
//! (docs/REVIEW_GATES.md) and no independent human has reviewed it.
//!
//! Two halves, and AegisQ never signs:
//!
//! * [`statement`]: an in-toto Statement v1 whose subject is a report's file
//!   name and the SHA-256 of its exact bytes (no JSON canonicalisation), for
//!   an external signer: `ssh-keygen -Y sign -n aegisq-report`,
//!   `cosign attest-blob`, a KMS or an HSM. [`dsse_envelope`] wraps it as an
//!   unsigned DSSE envelope.
//! * [`verify_sshsig`]: verifies an SSHSIG signature (Ed25519 or ECDSA P-256,
//!   namespace [`NAMESPACE`]) over a report, or over a statement that
//!   [`check_statement`] ties to a report, against an OpenSSH allowed-signers
//!   file ([`AllowedSigners`]). The signature itself is checked by the
//!   RustCrypto `ssh-key` crate (`PublicKey::verify`); this module composes no
//!   cryptography. Sigstore bundles are left to `cosign verify-blob`.
//!
//! Every input is untrusted and read with a size cap by the caller. Error
//! messages name line numbers and reasons, never the content of the files,
//! so a file passed by mistake is not copied into a terminal or a CI log. A
//! file with a private-key header is refused before it is parsed
//! ([`refuse_private_key`]).
//!
//! The design is in docs/design/signing.md.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use ssh_key::{Algorithm, EcdsaCurve, HashAlg, PublicKey, SshSig};
use std::fmt;

/// The SSHSIG namespace of a signature over an AegisQ report or statement.
/// A signature made for anything else (a commit, a file) does not verify.
pub const NAMESPACE: &str = "aegisq-report";

/// `_type` of an in-toto Statement v1.
pub const STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";

/// `predicateType` of AegisQ's report predicate. Version 0 while
/// experimental-signing is unreviewed.
pub const PREDICATE_TYPE: &str = "https://github.com/marioiubas/quantumencrypt/attestation/report/v0";

/// DSSE `payloadType` of an in-toto statement.
pub const DSSE_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";

/// The label every output of this module carries until a human review is
/// recorded in docs/reviews/LEDGER.toml.
pub const UNREVIEWED: &str = "UNREVIEWED: experimental-signing has had no independent human review (docs/REVIEW_STATUS.md); \
do not rely on it as the only control";

/// Caps on the inputs, applied by the caller when reading them.
pub const MAX_SIGNATURE_BYTES: u64 = 64 * 1024;
pub const MAX_ALLOWED_SIGNERS_BYTES: u64 = 1024 * 1024;
pub const MAX_STATEMENT_BYTES: u64 = 1024 * 1024;
pub const MAX_POLICY_BYTES: u64 = 16 * 1024 * 1024;

/// Longest allowed-signers line, and most entries, accepted.
const MAX_LINE: usize = 16 * 1024;
pub(crate) const MAX_ENTRIES: usize = 10_000;
/// Most subjects read from a statement.
const MAX_SUBJECTS: usize = 1024;

/// Lower-case hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Refuse a file that holds a private key, before anything parses it.
/// AegisQ never reads private keys (docs/PLAN_1.0.md, "Never").
pub fn refuse_private_key(what: &str, bytes: &[u8]) -> Result<(), String> {
    const MARKER: &[u8] = b"PRIVATE KEY-----";
    if bytes.windows(MARKER.len()).any(|w| w == MARKER) {
        return Err(format!("{what} looks like a private key; AegisQ never reads private keys, so it was not parsed"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Statements

/// What `aegisq attest` records about a report.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Predicate {
    /// Always "aegisq".
    pub tool: String,
    /// Version of AegisQ that wrote the statement.
    pub tool_version: String,
    /// "aegisq-json" (a native JSON report, diff or policy check),
    /// "cyclonedx", "sarif" or "other".
    pub report_format: String,
    /// `schema_version` of a native JSON report; null otherwise.
    pub report_schema_version: Option<String>,
    /// Version of AegisQ that wrote a native JSON report; null otherwise.
    pub report_tool_version: Option<String>,
    /// SHA-256 of the policy file the operator named (`attest --policy`).
    pub policy_sha256: Option<String>,
    /// The operator declared the report was written with `--reproducible`.
    /// Declared, not checked.
    pub reproducible: bool,
    /// "UNREVIEWED" until experimental-signing has a human review.
    pub review: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Subject {
    pub name: String,
    pub digest: Digests,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Digests {
    pub sha256: String,
}

/// An in-toto Statement v1 with AegisQ's report predicate.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Statement {
    #[serde(rename = "_type")]
    pub type_: String,
    pub subject: Vec<Subject>,
    #[serde(rename = "predicateType")]
    pub predicate_type: String,
    pub predicate: Predicate,
}

impl Statement {
    /// Pretty JSON with a final newline. The field order is fixed, so the
    /// same inputs give the same bytes.
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("statement serialises") + "\n"
    }
}

impl Predicate {
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("predicate serialises") + "\n"
    }
}

/// The fields of a report that decide its format and the versions the
/// predicate copies. Everything else is skipped unread.
#[derive(Deserialize)]
struct ReportHead {
    #[serde(default)]
    tool: Option<serde_json::Value>,
    #[serde(default)]
    schema_version: Option<serde_json::Value>,
    #[serde(default)]
    version: Option<serde_json::Value>,
    #[serde(default, rename = "bomFormat")]
    bom_format: Option<serde_json::Value>,
    #[serde(default)]
    runs: Option<serde::de::IgnoredAny>,
}

/// A version string copied from a report only when it is a plain version
/// (`[0-9A-Za-z.+-]`, at most 64 characters); anything else becomes null.
fn plain_version(v: Option<serde_json::Value>) -> Option<String> {
    match v {
        Some(serde_json::Value::String(s))
            if !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-')) =>
        {
            Some(s)
        }
        _ => None,
    }
}

/// Build the statement for a report: `name` is its file name, `report` its
/// exact bytes. `policy_sha256` is the SHA-256 of the policy file the
/// operator named, if any.
pub fn statement(name: &str, report: &[u8], policy_sha256: Option<String>, reproducible: bool) -> Statement {
    let mut predicate = Predicate {
        tool: "aegisq".into(),
        tool_version: aegisq_core::VERSION.into(),
        report_format: "other".into(),
        report_schema_version: None,
        report_tool_version: None,
        policy_sha256,
        reproducible,
        review: "UNREVIEWED".into(),
    };
    if let Ok(head) = serde_json::from_slice::<ReportHead>(report) {
        if head.tool.as_ref().and_then(|t| t.as_str()) == Some("aegisq") {
            predicate.report_format = "aegisq-json".into();
            predicate.report_schema_version = plain_version(head.schema_version);
            predicate.report_tool_version = plain_version(head.version);
        } else if head.bom_format.as_ref().and_then(|b| b.as_str()) == Some("CycloneDX") {
            predicate.report_format = "cyclonedx".into();
        } else if head.runs.is_some() {
            predicate.report_format = "sarif".into();
        }
    }
    Statement {
        type_: STATEMENT_TYPE.into(),
        subject: vec![Subject { name: name.into(), digest: Digests { sha256: sha256_hex(report) } }],
        predicate_type: PREDICATE_TYPE.into(),
        predicate,
    }
}

/// An unsigned DSSE envelope around `statement_json` (its exact bytes,
/// base64 with the standard alphabet and padding), for signers that add the
/// signatures themselves.
pub fn dsse_envelope(statement_json: &str) -> String {
    use base64::Engine;
    let envelope = serde_json::json!({
        "payloadType": DSSE_PAYLOAD_TYPE,
        "payload": base64::engine::general_purpose::STANDARD.encode(statement_json.as_bytes()),
        "signatures": [],
    });
    serde_json::to_string_pretty(&envelope).expect("envelope serialises") + "\n"
}

/// What reading a statement back needs; everything else is ignored.
#[derive(Deserialize)]
struct StatementIn {
    #[serde(rename = "_type")]
    type_: String,
    subject: Vec<SubjectIn>,
    #[serde(rename = "predicateType")]
    predicate_type: String,
}

#[derive(Deserialize)]
struct SubjectIn {
    #[serde(default)]
    digest: std::collections::BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct EnvelopeIn {
    #[serde(rename = "payloadType")]
    payload_type: String,
    payload: String,
}

/// Check that a statement (or an unsigned DSSE envelope around one) is
/// AegisQ's report statement and names `report_sha256` among its subjects.
/// The statement's signature is checked separately, over its exact bytes.
pub fn check_statement(statement: &[u8], report_sha256: &str) -> Result<(), String> {
    let bad = |why: &str| format!("the statement is not an AegisQ report statement: {why}");
    // Typed parsing throughout, so a duplicated key is an error rather than
    // read one way here and another way by the tools of whoever signed it.
    // JSON is UTF-8 (RFC 8259); serde_json would skip invalid bytes in the
    // fields it ignores unchecked, so check the whole text first.
    let statement = std::str::from_utf8(statement).map_err(|_| bad("it is not UTF-8"))?;
    let s: StatementIn = match serde_json::from_str::<StatementIn>(statement) {
        Ok(s) => s,
        Err(_) => {
            let e: EnvelopeIn = serde_json::from_str(statement)
                .map_err(|_| bad("neither a statement with _type, subject and predicateType nor a DSSE envelope"))?;
            if e.payload_type != DSSE_PAYLOAD_TYPE {
                return Err(bad("the DSSE payload is not an in-toto statement"));
            }
            use base64::Engine;
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(e.payload.as_bytes())
                .map_err(|_| bad("the DSSE payload is not base64"))?;
            let decoded = String::from_utf8(decoded).map_err(|_| bad("the DSSE payload is not UTF-8"))?;
            serde_json::from_str(&decoded).map_err(|_| bad("the DSSE payload is not a statement with _type, subject and predicateType"))?
        }
    };
    if s.type_ != STATEMENT_TYPE {
        return Err(bad("_type is not in-toto Statement v1"));
    }
    if s.predicate_type != PREDICATE_TYPE {
        return Err(bad("predicateType is not AegisQ's report predicate"));
    }
    if s.subject.is_empty() || s.subject.len() > MAX_SUBJECTS {
        return Err(bad("it must have between 1 and 1024 subjects"));
    }
    if s.subject.iter().any(|sub| sub.digest.get("sha256").map(String::as_str) == Some(report_sha256)) {
        Ok(())
    } else {
        Err(format!("the report's SHA-256 digest ({report_sha256}) is not a subject of the statement"))
    }
}

// ---------------------------------------------------------------------------
// Allowed signers

/// One usable entry of an allowed-signers file.
#[derive(Debug, Clone)]
pub struct AllowedSigner {
    /// Principals as written (comma-separated in the file), for display.
    pub principals: Vec<String>,
    pub key: PublicKey,
    /// Line number in the file, from 1.
    pub line: usize,
}

/// The entries of an OpenSSH allowed-signers file (`ssh-keygen(1)`, ALLOWED
/// SIGNERS) that may sign AegisQ reports.
///
/// Each line is `principals [options] keytype base64-key [comment]`. Only
/// Ed25519 (`ssh-ed25519`) and ECDSA P-256 (`ecdsa-sha2-nistp256`) keys are
/// used; lines with other OpenSSH key types are skipped and counted. The only
/// option implemented is `namespaces="..."` with exact names: an entry whose
/// list does not name [`NAMESPACE`] is skipped. Every other option
/// (`cert-authority`, `valid-after`, `valid-before`, anything unknown) and
/// namespace patterns are errors, because ignoring a restriction would widen
/// trust.
#[derive(Debug, Clone, Default)]
pub struct AllowedSigners {
    pub entries: Vec<AllowedSigner>,
    /// Lines with key types AegisQ does not verify.
    pub skipped_key_types: usize,
    /// Lines whose `namespaces` option does not name [`NAMESPACE`].
    pub skipped_namespaces: usize,
}

/// OpenSSH key type names, so a line's options can be told from its key
/// type the way `ssh-keygen` does.
pub(crate) fn is_key_type(token: &str) -> bool {
    let base = token.strip_suffix("-cert-v01@openssh.com").unwrap_or(token);
    matches!(
        base,
        "ssh-ed25519"
            | "ssh-rsa"
            | "ssh-dss"
            | "ecdsa-sha2-nistp256"
            | "ecdsa-sha2-nistp384"
            | "ecdsa-sha2-nistp521"
            | "sk-ssh-ed25519@openssh.com"
            | "sk-ecdsa-sha2-nistp256@openssh.com"
            | "rsa-sha2-256"
            | "rsa-sha2-512"
    ) || base.starts_with("ssh-mldsa")
        || base.starts_with("mldsa")
}

/// Whether AegisQ verifies signatures by this kind of key.
fn supported(algorithm: &Algorithm) -> bool {
    matches!(algorithm, Algorithm::Ed25519 | Algorithm::Ecdsa { curve: EcdsaCurve::NistP256 })
}

/// Split on whitespace, keeping double-quoted runs (which may hold spaces)
/// inside their token. An unterminated quote is an error.
pub(crate) fn tokens(line: &str) -> Result<Vec<&str>, &'static str> {
    let mut out = Vec::new();
    let mut start = None;
    let mut quoted = false;
    for (i, c) in line.char_indices() {
        if c == '"' {
            quoted = !quoted;
        }
        if c.is_whitespace() && !quoted {
            if let Some(s) = start.take() {
                out.push(&line[s..i]);
            }
        } else if start.is_none() {
            start = Some(i);
        }
    }
    if quoted {
        return Err("unterminated quote");
    }
    if let Some(s) = start {
        out.push(&line[s..]);
    }
    Ok(out)
}

/// Split options on commas outside quotes.
pub(crate) fn split_options(options: &str) -> Result<Vec<&str>, &'static str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut quoted = false;
    for (i, c) in options.char_indices() {
        match c {
            '"' => quoted = !quoted,
            ',' if !quoted => {
                out.push(&options[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    if quoted {
        return Err("unterminated quote");
    }
    out.push(&options[start..]);
    Ok(out)
}

/// Whether the entry's options allow [`NAMESPACE`]: true with no
/// `namespaces` option, else whether the list names it exactly. As in
/// OpenSSH, option names compare without case and namespaces with case.
fn namespace_allowed(options: &str) -> Result<bool, String> {
    const NAMESPACES: &str = "namespaces=";
    let mut allowed = true;
    let mut seen = false;
    for opt in split_options(options)? {
        let lower = opt.to_ascii_lowercase();
        if lower.starts_with(NAMESPACES) {
            // The value as written: `lower` differs from `opt` only in the
            // case of ASCII letters, so the prefix has the same length.
            let value = &opt[NAMESPACES.len()..];
            if seen {
                return Err("namespaces is given twice".into());
            }
            seen = true;
            let list = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')).ok_or("namespaces must be a quoted list")?;
            let names: Vec<&str> = list.split(',').map(str::trim).collect();
            if names.iter().any(|n| n.is_empty() || n.contains(['*', '?', '!'])) {
                return Err("namespace patterns are not supported; list exact namespaces".into());
            }
            allowed = names.contains(&NAMESPACE);
        } else if lower == "cert-authority" {
            return Err("cert-authority is not supported (certificates are not verified)".into());
        } else if lower.starts_with("valid-after=") || lower.starts_with("valid-before=") {
            return Err("valid-after and valid-before are not supported (an SSHSIG carries no signing time)".into());
        } else {
            return Err("unknown option".into());
        }
    }
    Ok(allowed)
}

impl AllowedSigners {
    /// Parse an allowed-signers file. Errors name the line, never its
    /// content.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        refuse_private_key("the allowed-signers file", bytes)?;
        let text = std::str::from_utf8(bytes).map_err(|_| "the allowed-signers file is not UTF-8".to_string())?;
        let mut signers = AllowedSigners::default();
        for (i, raw) in text.lines().enumerate() {
            let n = i + 1;
            let err = |why: &str| format!("allowed-signers line {n}: {why}");
            if raw.len() > MAX_LINE {
                return Err(err("longer than 16 KiB"));
            }
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.chars().any(|c| c.is_control() && c != '\t') {
                return Err(err("control characters"));
            }
            let toks = tokens(line).map_err(err)?;
            let (principals, options, key_type, key_b64) = match toks.as_slice() {
                [p, t, k, ..] if is_key_type(t) => (*p, "", *t, *k),
                [p, o, t, k, ..] if is_key_type(t) => (*p, *o, *t, *k),
                [_, t] if is_key_type(t) => return Err(err("no key after the key type")),
                [_, _, t] if is_key_type(t) => return Err(err("no key after the key type")),
                _ => return Err(err("expected `principals [options] keytype key`")),
            };
            let namespace_ok = if options.is_empty() { true } else { namespace_allowed(options).map_err(|e| err(&e))? };
            let principals: Vec<String> = principals
                .trim_matches('"')
                .split(',')
                .map(|p| p.trim().chars().take(256).collect::<String>())
                .filter(|p| !p.is_empty())
                .collect();
            if principals.is_empty() {
                return Err(err("no principals"));
            }
            let key = PublicKey::from_openssh(&format!("{key_type} {key_b64}"));
            let key = match key {
                Ok(k) => k,
                // A known key type this build cannot decode (RSA, DSA,
                // security keys, certificates, ML-DSA): not usable here.
                Err(_) if !matches!(key_type, "ssh-ed25519" | "ecdsa-sha2-nistp256") => {
                    signers.skipped_key_types += 1;
                    continue;
                }
                Err(_) => return Err(err("the key does not decode")),
            };
            if !supported(&key.algorithm()) {
                signers.skipped_key_types += 1;
                continue;
            }
            if !namespace_ok {
                signers.skipped_namespaces += 1;
                continue;
            }
            if signers.entries.len() >= MAX_ENTRIES {
                return Err(err("more than 10000 entries"));
            }
            signers.entries.push(AllowedSigner { principals, key, line: n });
        }
        Ok(signers)
    }
}

// ---------------------------------------------------------------------------
// Verification

/// A signature that verified.
#[derive(Debug, Clone)]
pub struct Verified {
    /// Principals of every allowed-signers entry for the key, in file order.
    pub principals: Vec<String>,
    /// `ED25519` or `ECDSA-P256`.
    pub key_type: &'static str,
    /// OpenSSH SHA-256 fingerprint of the signing key (`SHA256:...`).
    pub fingerprint: String,
    /// `sha256` or `sha512`: the hash SSHSIG applied to the message.
    pub hash: &'static str,
}

impl fmt::Display for Verified {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "signed by {} key {} (principals: {}), namespace {NAMESPACE}, {}",
            self.key_type,
            self.fingerprint,
            self.principals.join(", "),
            self.hash
        )
    }
}

/// Printable form of a namespace taken from an untrusted signature.
fn shown(s: &str) -> String {
    let mut out: String = s.chars().take(64).map(|c| if c.is_control() { '?' } else { c }).collect();
    if s.chars().count() > 64 {
        out.push_str("...");
    }
    out
}

/// Verify the SSHSIG signature in `sig_pem` (an armoured `-----BEGIN SSH
/// SIGNATURE-----` file) over `message`, made for [`NAMESPACE`] by a key in
/// `signers`. Every failure is an `Err` with the reason.
pub fn verify_sshsig(message: &[u8], sig_pem: &[u8], signers: &AllowedSigners) -> Result<Verified, String> {
    refuse_private_key("the signature file", sig_pem).map_err(|e| format!("{e} (refused)"))?;
    let sig = SshSig::from_pem(sig_pem).map_err(|_| "the signature file is not a valid SSH signature".to_string())?;
    // The version is outside the signed data, and `ssh-key` (like OpenSSH)
    // accepts any version up to 1. Only version 1 exists, so anything else
    // is an altered signature file.
    if sig.version() != 1 {
        return Err("the signature file is not a version 1 SSH signature".into());
    }
    if sig.namespace() != NAMESPACE {
        return Err(format!("the signature was made for namespace '{}', not '{NAMESPACE}'", shown(sig.namespace())));
    }
    let key_type = match sig.algorithm() {
        Algorithm::Ed25519 => "ED25519",
        Algorithm::Ecdsa { curve: EcdsaCurve::NistP256 } => "ECDSA-P256",
        _ => return Err("the signature's key type is not supported (Ed25519 and ECDSA P-256 only)".into()),
    };
    let matching: Vec<&AllowedSigner> = signers.entries.iter().filter(|e| e.key.key_data() == sig.public_key()).collect();
    let Some(first) = matching.first() else {
        return Err("the signing key is not in the allowed signers (for this namespace)".into());
    };
    first
        .key
        .verify(NAMESPACE, message, &sig)
        .map_err(|_| "the signature does not verify: the signed bytes differ, or the signature was altered".to_string())?;
    let mut principals: Vec<String> = Vec::new();
    for p in matching.iter().flat_map(|e| e.principals.iter()) {
        if !principals.contains(p) {
            principals.push(p.clone());
        }
    }
    Ok(Verified {
        principals: principals.iter().map(|p| shown(p)).collect(),
        key_type,
        fingerprint: first.key.fingerprint(HashAlg::Sha256).to_string(),
        hash: match sig.hash_alg() {
            HashAlg::Sha256 => "sha256",
            _ => "sha512",
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // TEST ONLY fixtures from crates/aegisq-cli/tests/fixtures/signing.
    const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../aegisq-cli/tests/fixtures/signing");

    fn read(name: &str) -> Vec<u8> {
        std::fs::read(format!("{FIXTURES}/{name}")).unwrap()
    }

    fn signers() -> AllowedSigners {
        AllowedSigners::parse(&read("allowed_signers")).unwrap()
    }

    #[test]
    fn sha256_of_empty_input() {
        assert_eq!(sha256_hex(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }

    #[test]
    fn statement_names_the_digest_of_the_exact_bytes() {
        let a = statement("r.json", b"{\"tool\":\"aegisq\"}", None, false);
        let b = statement("r.json", b"{\"tool\": \"aegisq\"}", None, false);
        // Same JSON value, different bytes: different digests (no
        // canonicalisation).
        assert_ne!(a.subject[0].digest, b.subject[0].digest);
        assert_eq!(a.to_json(), statement("r.json", b"{\"tool\":\"aegisq\"}", None, false).to_json());
        check_statement(a.to_json().as_bytes(), &a.subject[0].digest.sha256).unwrap();
        assert!(check_statement(a.to_json().as_bytes(), &b.subject[0].digest.sha256).is_err());
    }

    #[test]
    fn envelope_payload_round_trips_through_check_statement() {
        let s = statement("r.json", b"x", None, true);
        let e = dsse_envelope(&s.to_json());
        check_statement(e.as_bytes(), &sha256_hex(b"x")).unwrap();
        let wrong_type = e.replace(DSSE_PAYLOAD_TYPE, "text/plain");
        assert!(check_statement(wrong_type.as_bytes(), &sha256_hex(b"x")).is_err());
    }

    #[test]
    fn check_statement_rejects_other_statements_and_garbage() {
        let digest = sha256_hex(b"x");
        let s = statement("r.json", b"x", None, false).to_json();
        for bad in [
            s.replace(STATEMENT_TYPE, "https://in-toto.io/Statement/v0.1"),
            s.replace(PREDICATE_TYPE, "https://slsa.dev/provenance/v1"),
            "{}".to_string(),
            "not json".to_string(),
            r#"{"_type":"https://in-toto.io/Statement/v1","subject":[],"predicateType":"x"}"#.to_string(),
        ] {
            assert!(check_statement(bad.as_bytes(), &digest).is_err(), "{bad}");
        }
        // JSON is UTF-8 (RFC 8259): bytes that are not are refused even in a
        // field AegisQ does not read, where serde_json would skip them
        // unchecked and a stricter reader would refuse the statement (found
        // by the attest_verify fuzz target:
        // fuzz/corpus/attest_verify/regression-statement-not-utf8).
        let mut not_utf8 = s.clone().into_bytes();
        not_utf8.insert(s.find("UNREVIEWED").unwrap() + 2, 0xb6);
        assert!(check_statement(&not_utf8, &digest).unwrap_err().contains("UTF-8"));
        use base64::Engine;
        let envelope = serde_json::json!({
            "payloadType": DSSE_PAYLOAD_TYPE,
            "payload": base64::engine::general_purpose::STANDARD.encode(&not_utf8),
            "signatures": [],
        });
        assert!(check_statement(envelope.to_string().as_bytes(), &digest).unwrap_err().contains("UTF-8"));
        // Every truncation (short of the final newline) is an error, never a
        // panic.
        for i in 0..s.trim_end().len() {
            assert!(check_statement(&s.as_bytes()[..i], &digest).is_err());
        }
    }

    #[test]
    fn fixture_signatures_verify_and_tampering_fails() {
        let s = signers();
        assert_eq!(s.entries.len(), 2);
        let before = read("before.json");
        let v = verify_sshsig(&before, &read("before.json.sig"), &s).unwrap();
        assert_eq!(v.key_type, "ED25519");
        assert_eq!(v.principals, ["alice@example.test"]);
        assert!(v.fingerprint.starts_with("SHA256:"));
        let after = read("after.json");
        assert_eq!(verify_sshsig(&after, &read("after.json.sig"), &s).unwrap().key_type, "ECDSA-P256");
        assert!(verify_sshsig(&after, &read("before.json.sig"), &s).is_err());
        assert!(verify_sshsig(&before, &read("before.json.mallory.sig"), &s).unwrap_err().contains("not in the allowed signers"));
        assert!(verify_sshsig(&before, &read("before.json.other-namespace.sig"), &s).unwrap_err().contains("namespace"));
    }

    #[test]
    fn every_truncation_of_a_signature_fails_cleanly() {
        let s = signers();
        let before = read("before.json");
        let sig = read("before.json.sig");
        for i in 0..sig.len() - 1 {
            assert!(verify_sshsig(&before, &sig[..i], &s).is_err(), "truncated at {i}");
        }
    }

    #[test]
    fn allowed_signers_parsing_is_bounded_and_strict() {
        let alice = String::from_utf8(read("alice.pub")).unwrap();
        let alice = alice.trim();
        let ok = |text: &str| AllowedSigners::parse(text.as_bytes()).unwrap();
        assert_eq!(ok("").entries.len(), 0);
        assert_eq!(ok(&format!("\"a@x, b@x\" {alice}")).entries[0].principals, ["a@x", "b@x"]);
        assert_eq!(ok(&format!("a@x namespaces=\"git\" {alice}")).skipped_namespaces, 1);
        assert_eq!(ok("a@x ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ").skipped_key_types, 1);
        let line = format!("a@x {alice}\n").repeat(3);
        assert_eq!(ok(&line).entries.len(), 3);
        for bad in [
            format!("a@x {}", "x".repeat(MAX_LINE)),
            format!("a@x cert-authority {alice}"),
            format!("a@x namespaces=git {alice}"),
            format!("a@x namespaces=\"\" {alice}"),
            format!("a@x namespaces=\"a\",namespaces=\"b\" {alice}"),
            "a@x ssh-ed25519 AAAA".to_string(),
            "a@x\u{1b}[31m ssh-ed25519 AAAA".to_string(),
            "lonely".to_string(),
        ] {
            let e = AllowedSigners::parse(bad.as_bytes()).unwrap_err();
            assert!(e.starts_with("allowed-signers line 1:"), "{bad}: {e}");
        }
        assert!(AllowedSigners::parse(b"\xff\xfe").is_err());
        // Option names compare without case and namespaces with case, as in
        // OpenSSH (found by the attest_allowed_signers fuzz target:
        // fuzz/corpus/attest_allowed_signers/regression-namespace-case).
        assert_eq!(ok(&format!("a@x NameSpaces=\"aegisq-report\" {alice}")).entries.len(), 1);
        for other in ["AegisQ-Report", "git,aEgisq-report", "AEGISQ-REPORT"] {
            let s = ok(&format!("a@x namespaces=\"{other}\" {alice}"));
            assert_eq!((s.entries.len(), s.skipped_namespaces), (0, 1), "{other}");
        }
        assert!(AllowedSigners::parse(b"-----BEGIN OPENSSH PRIVATE KEY-----\n").unwrap_err().contains("private key"));
    }
}
