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
//!   namespace [`NAMESPACE`]) by one named signer over a report, or over a
//!   statement that [`check_statement`] ties to a report, against an OpenSSH
//!   allowed-signers file ([`AllowedSigners`]). The signature itself is checked by the
//!   RustCrypto `ssh-key` crate (`PublicKey::verify`); this module composes no
//!   cryptography. Sigstore bundles are left to `cosign verify-blob`.
//!
//! Every input is untrusted and read with a size cap by the caller. Error
//! messages name line numbers and reasons, never the content of the files,
//! so a file passed by mistake is not copied into a terminal or a CI log. A
//! file with a private-key header is refused before it is parsed
//! ([`refuse_private_key`], [`refuse_private_key_file`]).
//!
//! What was signed must have one meaning. Two JSON readers may disagree about
//! a repeated key, and two readers of an allowed-signers file about where a
//! field ends; in both cases the input is refused rather than read one way.
//!
//! The design is in docs/design/signing.md.

use crate::json_in::Obj;
use aegisq_core::one_reading::{self, folded, NoReading};
use aegisq_core::untrusted::{is_unsafe_char, json_document, safe_text};
use aegisq_policy::Document;
use serde::de::{Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use ssh_key::public::{EcdsaPublicKey, KeyData};
use ssh_key::{Algorithm, EcdsaCurve, HashAlg, PublicKey, SshSig};
use std::collections::BTreeSet;
use std::fmt;
use std::sync::LazyLock;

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
/// Most characters shown of a name taken from a statement or a report.
pub const MAX_SHOWN_NAME: usize = 256;
/// Most principals in one entry, and the length of a principal or namespace.
pub(crate) const MAX_PRINCIPALS: usize = 64;
pub(crate) const MAX_PRINCIPAL: usize = 256;

/// Lower-case hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// What gives a private key away: the end of a PEM or OpenPGP header, and the
/// start of a PuTTY key file.
const PRIVATE_KEY_MARKERS: [&[u8]; 3] = [b"PRIVATE KEY-----", b"PRIVATE KEY BLOCK-----", b"PuTTY-User-Key-File-"];

/// Refuse a file that holds a private key anywhere, before anything parses
/// it: for signature and allowed-signers files, which never hold one.
/// AegisQ never reads private keys (docs/PLAN_1.0.md, "Never").
pub fn refuse_private_key(what: &str, bytes: &[u8]) -> Result<(), String> {
    if PRIVATE_KEY_MARKERS.iter().any(|m| bytes.windows(m.len()).any(|w| w == *m)) {
        return Err(format!("{what} looks like a private key; AegisQ never reads private keys, so it was not parsed"));
    }
    Ok(())
}

/// Refuse a file that is a private key, going by its first line: for reports
/// and statements, which may name such a header in their text.
pub fn refuse_private_key_file(what: &str, bytes: &[u8]) -> Result<(), String> {
    let text = bytes.trim_ascii_start();
    let line = text.split(|b| matches!(b, b'\n' | b'\r')).next().unwrap_or_default();
    if line.starts_with(b"-----BEGIN ") || line.starts_with(b"PuTTY-") {
        return refuse_private_key(what, line);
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
        json_document(serde_json::to_string_pretty(self).expect("statement serialises")) + "\n"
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
    tool: Short,
    #[serde(default)]
    schema_version: Short,
    #[serde(default)]
    version: Short,
    #[serde(default, rename = "bomFormat")]
    bom_format: Short,
}

/// Whether `report` is a SARIF log and no report that AegisQ reads: it has
/// `runs`, and beside it nothing that the format does not have at its top.
/// Whatever else it has could be the field of a report, in some case, and
/// then it is checked as one (CB-1).
fn is_sarif(report: &[u8]) -> bool {
    const TOP: [&str; 5] = ["$schema", "version", "runs", "inlineExternalProperties", "properties"];
    struct Keys(bool);
    impl<'de> Deserialize<'de> for Keys {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            struct V;
            impl<'de> Visitor<'de> for V {
                type Value = Keys;
                fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                    f.write_str("an object")
                }
                fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Keys, A::Error> {
                    let (mut runs, mut other) = (false, false);
                    while let Some((key, _)) = a.next_entry::<String, IgnoredAny>()? {
                        runs |= key == "runs";
                        other |= !TOP.contains(&key.as_str());
                    }
                    Ok(Keys(runs && !other))
                }
            }
            d.deserialize_map(V)
        }
    }
    serde_json::from_slice(report).is_ok_and(|Keys(sarif)| sarif)
}

/// A string short enough to be one of the values looked for; any other value
/// is passed over, not held, however large it is.
#[derive(Default)]
struct Short(Option<String>);

/// Longest version taken over from a report.
const MAX_VERSION: usize = 64;

impl<'de> Deserialize<'de> for Short {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Short;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a JSON value")
            }
            fn visit_unit<E>(self) -> Result<Short, E> {
                Ok(Short(None))
            }
            fn visit_bool<E>(self, _: bool) -> Result<Short, E> {
                Ok(Short(None))
            }
            fn visit_i64<E>(self, _: i64) -> Result<Short, E> {
                Ok(Short(None))
            }
            fn visit_u64<E>(self, _: u64) -> Result<Short, E> {
                Ok(Short(None))
            }
            fn visit_f64<E>(self, _: f64) -> Result<Short, E> {
                Ok(Short(None))
            }
            fn visit_str<E>(self, s: &str) -> Result<Short, E> {
                Ok(Short((s.len() <= MAX_VERSION).then(|| s.to_owned())))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Short, A::Error> {
                while a.next_element::<IgnoredAny>()?.is_some() {}
                Ok(Short(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Short, A::Error> {
                while a.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(Short(None))
            }
        }
        d.deserialize_any(V)
    }
}

impl Short {
    fn is(&self, want: &str) -> bool {
        self.0.as_deref() == Some(want)
    }

    fn version(self) -> Option<String> {
        self.0.filter(|s| plain_version(s))
    }
}

/// Whether a version is copied from a report: only a plain one is
/// (`[0-9A-Za-z.+-]`, at most 64 characters); anything else becomes null.
fn plain_version(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_VERSION && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-'))
}

/// The predicate of a report's exact bytes.
fn predicate(report: &[u8], policy_sha256: Option<String>, reproducible: bool) -> Predicate {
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
    let (Ok(kind), Ok(Obj(head))) = (Document::of(report), serde_json::from_slice::<Obj<ReportHead>>(report)) else {
        return predicate;
    };
    match kind {
        Document::Cbom if head.bom_format.is("CycloneDX") => predicate.report_format = "cyclonedx".into(),
        Document::Cbom => {}
        Document::Native if head.tool.is("aegisq") => {
            predicate.report_format = "aegisq-json".into();
            predicate.report_schema_version = head.schema_version.version();
            predicate.report_tool_version = head.version.version();
        }
        Document::Native if is_sarif(report) => predicate.report_format = "sarif".into(),
        Document::Native => {}
    }
    predicate
}

/// Build the statement for a report: `name` is its file name, `report` its
/// exact bytes. `policy_sha256` is the SHA-256 of the policy file the
/// operator named, if any.
pub fn statement(name: &str, report: &[u8], policy_sha256: Option<String>, reproducible: bool) -> Statement {
    Statement {
        type_: STATEMENT_TYPE.into(),
        subject: vec![Subject { name: name.into(), digest: Digests { sha256: sha256_hex(report) } }],
        predicate_type: PREDICATE_TYPE.into(),
        predicate: predicate(report, policy_sha256, reproducible),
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

/// Whether `v` is the string `want`, or null for `None`.
fn is(v: &Value, want: Option<&str>) -> bool {
    match want {
        Some(w) => v.as_str() == Some(w),
        None => v.is_null(),
    }
}

/// Whether `o` has a key that differs from one of `names` only in case. A
/// reader that ignores case would read it, and this one does not.
fn looks_like(o: &Map<String, Value>, names: &[&str]) -> bool {
    o.keys().any(|k| names.iter().any(|n| k != n && folded(k) == folded(n)))
}

/// Whether a report that somebody signed, and that [`crate::diff`] will read,
/// says the same to every reader: a JSON object in which no key is repeated,
/// also not in another case, and no field that AegisQ reads has another case
/// (V5-2). Which fields those are depends on what the reader takes the
/// document for ([`Document::of`]) and on nothing else that is in it, and
/// `bomFormat`, which decides it, is always one of them (CB-1).
pub fn check_signed_report(report: &[u8]) -> Result<(), NoReading> {
    if let Ok(Document::Cbom) = Document::of(report) {
        return one_reading::check_any_case(report, crate::cbom_in::FIELDS.iter().copied());
    }
    // Also when the kind cannot be told, as with a repeated `bomFormat`: the
    // reading below finds out why.
    // Once for all the lines of a file: the schemas take longer to build than
    // a line takes to read (CA-1).
    static NAMES: LazyLock<BTreeSet<String>> = LazyLock::new(crate::schema::report_fields);
    one_reading::check_any_case(report, NAMES.iter().map(String::as_str).chain(["bomFormat"]))
}

/// The same for any file that somebody signed, which nothing here reads: a
/// table or Markdown has nothing to repeat, and SARIF has fields of its own.
/// JSON Lines are checked line by line. A file that starts as JSON does and
/// cannot be read as JSON is refused: another reader may take it, and what it
/// repeats was not seen (CB-2).
pub fn check_signed_file(file: &[u8]) -> Result<(), String> {
    let one = |document: &[u8]| {
        if matches!(Document::of(document), Ok(Document::Native)) && is_sarif(document) {
            one_reading::check_any_case(document, [])
        } else {
            check_signed_report(document)
        }
    };
    match one(file) {
        Err(NoReading::NotJson) if !starts_as_json(file) => Ok(()),
        Err(NoReading::NotJson) => {
            let mut lines = file.split(|b| *b == b'\n').filter(|l| !l.trim_ascii().is_empty());
            lines.try_for_each(one).map_err(|e| match e {
                NoReading::NotJson => "it starts as JSON does and cannot be read as JSON here (UTF-8 without a byte-order mark, and \
                                       numbers and characters that exist), so whether a key is repeated is not known"
                    .into(),
                e => e.to_string(),
            })
        }
        other => other.map_err(|e| e.to_string()),
    }
}

/// Whether the first character of `file` that is seen opens an object, or an
/// array with something of JSON in it. Byte-order marks, white space of any
/// kind and the zero bytes of UTF-16 are not seen.
fn starts_as_json(file: &[u8]) -> bool {
    let unseen = |c: &char| c.is_whitespace() || c.is_control() || *c == '\u{feff}';
    let mut seen = file.utf8_chunks().flat_map(|c| c.valid().chars()).filter(|c| !unseen(c));
    match seen.next() {
        Some('{') => true,
        // Markdown can start with a link, and a log with a bracket.
        Some('[') => matches!(seen.next(), Some('{' | '[' | ']' | '"')),
        _ => false,
    }
}

/// The members of a DSSE envelope.
const DSSE: [&str; 3] = ["payloadType", "payload", "signatures"];

fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Whether `p` is the predicate AegisQ writes for `report`: exactly the
/// fields of [`Predicate`], with the values that follow from the report's
/// bytes. What only the operator knows (`tool_version`, `policy_sha256`,
/// `reproducible`) has its type checked. `Err` names the first field that
/// differs.
fn check_predicate(p: &Map<String, Value>, report: &[u8]) -> Result<(), &'static str> {
    const FIELDS: [&str; 8] = [
        "tool",
        "tool_version",
        "report_format",
        "report_schema_version",
        "report_tool_version",
        "policy_sha256",
        "reproducible",
        "review",
    ];
    if p.keys().any(|k| !FIELDS.contains(&k.as_str())) {
        return Err("a field that this version does not define");
    }
    if let Some(missing) = FIELDS.iter().find(|f| !p.contains_key(**f)) {
        return Err(missing);
    }
    let want = predicate(report, None, false);
    let plain = |v: &Value| v.as_str().is_some_and(plain_version);
    let checks = [
        ("tool", is(&p["tool"], Some(&want.tool))),
        ("tool_version", plain(&p["tool_version"])),
        ("report_format", is(&p["report_format"], Some(&want.report_format))),
        ("report_schema_version", is(&p["report_schema_version"], want.report_schema_version.as_deref())),
        ("report_tool_version", is(&p["report_tool_version"], want.report_tool_version.as_deref())),
        ("policy_sha256", is(&p["policy_sha256"], None) || p["policy_sha256"].as_str().is_some_and(is_sha256)),
        ("reproducible", p["reproducible"].is_boolean()),
        ("review", is(&p["review"], Some(&want.review))),
    ];
    checks.iter().find(|(_, ok)| !ok).map_or(Ok(()), |(field, _)| Err(field))
}

/// Check that `statement` is the statement AegisQ writes about `report`,
/// whose SHA-256 is `digest`, and return the name it gives its one subject
/// (untrusted text, not compared with anything). The signature over the
/// statement's exact bytes is checked separately, and first.
///
/// The document must have one reading, so a repeated key at any depth (also
/// one that differs only in case), a key that is one of the fields read here
/// but for its case, an array for an object, a second subject, or a digest
/// other than one `sha256` is refused. The predicate is AegisQ's own and must have exactly
/// the fields and values it writes. Unknown fields of the statement and of
/// its subject are ignored, as in-toto Statement v1 requires of a consumer;
/// they are not reported, so nobody can take them for verified.
pub fn check_statement(statement: &[u8], report: &[u8], digest: &str) -> Result<String, String> {
    let bad = |why: &str| format!("the statement is not an AegisQ report statement: {why}");
    // JSON is UTF-8 (RFC 8259).
    std::str::from_utf8(statement).map_err(|_| bad("it is not UTF-8"))?;
    one_reading::check_any_case(statement, []).map_err(|e| bad(&e.to_string()))?;
    let s: Value = serde_json::from_slice(statement).map_err(|_| bad("it is not JSON"))?;
    let s = s.as_object().ok_or_else(|| bad("it is not a JSON object"))?;
    const CASE: &str = "a key is one of its fields but for the case, so readers may disagree about what it says";
    if looks_like(s, &["_type", "subject", "predicateType", "predicate"]) || looks_like(s, &DSSE) {
        return Err(bad(CASE));
    }
    // Also when it is a statement as well: a file with both readings has none.
    if DSSE.iter().any(|k| s.contains_key(*k)) {
        return Err(bad("it is a DSSE envelope, and AegisQ does not verify DSSE signatures; sign the statement itself with \
             `ssh-keygen -Y sign`, or check the envelope with the tool that signed it"));
    }
    if !s.get("_type").is_some_and(|t| is(t, Some(STATEMENT_TYPE))) {
        return Err(bad("_type is not in-toto Statement v1"));
    }
    if !s.get("predicateType").is_some_and(|t| is(t, Some(PREDICATE_TYPE))) {
        return Err(bad("predicateType is not AegisQ's report predicate"));
    }
    let Some(Value::Array(subjects)) = s.get("subject") else { return Err(bad("it has no list of subjects")) };
    let [subject] = subjects.as_slice() else { return Err(bad("it must have exactly one subject")) };
    let subject = subject.as_object().ok_or_else(|| bad("its subject is not an object"))?;
    if looks_like(subject, &["name", "digest"]) {
        return Err(bad(CASE));
    }
    let name = subject.get("name").and_then(Value::as_str).filter(|n| !n.is_empty()).ok_or_else(|| bad("its subject has no name"))?;
    let digests = subject.get("digest").and_then(Value::as_object).ok_or_else(|| bad("its subject has no digest"))?;
    let named = match digests.get("sha256").and_then(Value::as_str) {
        Some(d) if digests.len() == 1 && is_sha256(d) => d,
        _ => return Err(bad("the digest of its subject must be one sha256 of 64 lower-case hexadecimal digits, and nothing else")),
    };
    if named != digest {
        return Err(format!("the statement is about another file: its digest is not the report's SHA-256 ({digest})"));
    }
    let p = s.get("predicate").and_then(Value::as_object).ok_or_else(|| bad("it has no predicate"))?;
    check_predicate(p, report).map_err(|field| bad(&format!("its predicate does not fit the report ({field})")))?;
    Ok(name.to_owned())
}

// ---------------------------------------------------------------------------
// Allowed signers

/// One usable entry of an allowed-signers file.
#[derive(Debug, Clone)]
pub struct AllowedSigner {
    /// Principals as written (comma-separated in the file). A signature is
    /// checked for one of them, by exact comparison.
    pub principals: Vec<String>,
    pub key: PublicKey,
    /// Line number in the file, from 1.
    pub line: usize,
}

/// The entries of an OpenSSH allowed-signers file (`ssh-keygen(1)`, ALLOWED
/// SIGNERS) that may sign AegisQ reports.
///
/// Each line is `principals [options] keytype base64-key [comment]`, its
/// fields separated by spaces and tabs. Only
/// Ed25519 (`ssh-ed25519`) and ECDSA P-256 (`ecdsa-sha2-nistp256`) keys are
/// used; lines with other OpenSSH key types are skipped and counted. The only
/// option implemented is `namespaces="..."` with exact names: an entry whose
/// list does not name [`NAMESPACE`] is skipped. Every other option
/// (`cert-authority`, `valid-after`, `valid-before`, anything unknown) and
/// patterns among namespaces or principals are errors, because ignoring a
/// restriction would widen trust. So is any line that another reader could
/// split otherwise: a quote inside a field, a backslash, a character that is
/// not visible. A key that is not of the type its line names, a P-256 key that
/// is not an uncompressed point of the curve, and an Ed25519 key of small
/// order, for which anyone can make signatures, are errors too.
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
        "sk-ssh-ed25519" | "sk-ecdsa-sha2-nistp256" if base.len() < token.len()
    ) || matches!(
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
}

/// Whether `key` is base64 of an OpenSSH public key of the type its line
/// names: a key begins with the name of its type (RFC 4253, section 6.6).
fn holds_type(key: &str, key_type: &str) -> bool {
    use base64::Engine;
    let Ok(blob) = base64::engine::general_purpose::STANDARD.decode(key) else { return false };
    let Some((len, rest)) = blob.split_first_chunk::<4>() else { return false };
    // These two name a signature by an RSA key, not another kind of key.
    let key_type = if key_type.starts_with("rsa-sha2-") { "ssh-rsa" } else { key_type };
    rest.get(..u32::from_be_bytes(*len) as usize) == Some(key_type.as_bytes())
}

/// Whether AegisQ verifies signatures by this kind of key.
fn supported(algorithm: &Algorithm) -> bool {
    matches!(algorithm, Algorithm::Ed25519 | Algorithm::Ecdsa { curve: EcdsaCurve::NistP256 })
}

/// The next field of an allowed-signers line and what follows it. Fields end
/// at a space or tab outside double quotes, as in OpenSSH, and at no other
/// white space.
fn next_field(line: &str) -> Result<Option<(&str, &str)>, &'static str> {
    let line = line.trim_start_matches([' ', '\t']);
    if line.is_empty() {
        return Ok(None);
    }
    let mut quoted = false;
    for (i, c) in line.char_indices() {
        match c {
            '"' => quoted = !quoted,
            ' ' | '\t' if !quoted => return Ok(Some((&line[..i], &line[i..]))),
            _ => {}
        }
    }
    if quoted {
        return Err("unterminated quote");
    }
    Ok(Some((line, "")))
}

/// The fields of an allowed-signers line up to its key; a comment may follow
/// and is not looked at.
pub(crate) struct Fields<'a> {
    pub principals: &'a str,
    pub options: Option<&'a str>,
    pub key_type: &'a str,
    pub key: &'a str,
}

impl<'a> Fields<'a> {
    pub fn of(line: &'a str) -> Result<Self, &'static str> {
        const EXPECTED: &str = "expected `principals [options] keytype key`";
        let (principals, rest) = next_field(line)?.ok_or(EXPECTED)?;
        let (second, rest) = next_field(rest)?.ok_or(EXPECTED)?;
        let (options, key_type, rest) = if is_key_type(second) {
            (None, second, rest)
        } else {
            let (third, rest) = next_field(rest)?.filter(|(t, _)| is_key_type(t)).ok_or(EXPECTED)?;
            (Some(second), third, rest)
        };
        // The key of the line, not a comment that a quote joins to it.
        let key = rest.trim_start_matches([' ', '\t']);
        let key = &key[..key.find([' ', '\t']).unwrap_or(key.len())];
        if key.is_empty() {
            return Err("no key after the key type");
        }
        if [principals, options.unwrap_or_default()].iter().any(|f| f.contains('\\')) {
            return Err("a backslash (it does not escape anything here)");
        }
        Ok(Fields { principals, options, key_type, key })
    }
}

/// Whether `s` can be a principal: an exact name, not a pattern.
pub fn check_principal(s: &str) -> Result<(), &'static str> {
    if s.is_empty() {
        Err("a principal is empty")
    } else if s.chars().count() > MAX_PRINCIPAL {
        Err("a principal is longer than 256 characters")
    } else if s.contains(['*', '?', '!']) {
        Err("principal patterns are not supported; list exact principals")
    } else if s.chars().any(|c| c.is_whitespace() || is_unsafe_char(c) || matches!(c, '"' | ',' | '\\')) {
        Err("a principal holds white space, a quote, a comma, a backslash or a character that is not visible")
    } else {
        Ok(())
    }
}

/// The principals of the first field, which is either without quotes or
/// quoted as a whole. A quote anywhere else would join two fields into one:
/// `"alice"namespaces="git"` is not a name, and the restriction in it must
/// not be lost.
fn principals(field: &str) -> Result<Vec<&str>, &'static str> {
    let list = match field.strip_prefix('"') {
        Some(rest) => rest.strip_suffix('"').ok_or("a quote inside the principals")?,
        None => field,
    };
    if list.contains('"') {
        return Err("a quote inside the principals");
    }
    Ok(list.split(',').collect())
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
            let names: Vec<&str> = list.split(',').collect();
            if names.iter().any(|n| n.contains(['*', '?', '!'])) {
                return Err("namespace patterns are not supported; list exact namespaces".into());
            }
            // OpenSSH compares a name with its spaces, so ` aegisq-report`
            // after a comma is another namespace there.
            if names.iter().any(|n| n.is_empty() || n.len() > MAX_PRINCIPAL || n.contains('"') || n.chars().any(char::is_whitespace)) {
                return Err("a namespace is empty, too long, or holds white space or a quote".into());
            }
            allowed = names.contains(&NAMESPACE);
        } else if lower == "cert-authority" {
            return Err("cert-authority is not supported (certificates are not verified)".into());
        } else if lower.starts_with("valid-after=") || lower.starts_with("valid-before=") {
            return Err("valid-after and valid-before are not supported".into());
        } else {
            return Err("unknown option".into());
        }
    }
    Ok(allowed)
}

/// Whether a P-256 key is written as OpenSSH does, as an uncompressed point
/// (RFC 5656, section 3.1, leaves compression optional, and OpenSSH refuses
/// it), and is a point of the curve. Other keys are not looked at.
fn usual_point(key: &PublicKey) -> bool {
    match key.key_data() {
        KeyData::Ecdsa(k @ EcdsaPublicKey::NistP256(_)) => {
            k.as_sec1_bytes().len() == 65 && k.as_sec1_bytes()[0] == 4 && p256::ecdsa::VerifyingKey::try_from(k).is_ok()
        }
        _ => true,
    }
}

/// Whether `key` is an Ed25519 key that does not bind a signature to a
/// signer (`ed25519-dalek` calls it weak), or is no point at all.
fn weak(key: &PublicKey) -> bool {
    match key.key_data() {
        KeyData::Ed25519(k) => ed25519_dalek::VerifyingKey::from_bytes(&k.0).map_or(true, |k| k.is_weak()),
        _ => false,
    }
}

impl AllowedSigners {
    /// Parse an allowed-signers file. Errors name the line, never its
    /// content.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        refuse_private_key("the allowed-signers file", bytes)?;
        let text = std::str::from_utf8(bytes).map_err(|_| "the allowed-signers file is not UTF-8".to_string())?;
        // It would hide the `#` of a comment, or become part of a principal.
        if text.starts_with('\u{feff}') {
            return Err("the allowed-signers file starts with a byte-order mark".into());
        }
        let mut signers = AllowedSigners::default();
        for (i, raw) in text.lines().enumerate() {
            let n = i + 1;
            let err = |why: &str| format!("allowed-signers line {n}: {why}");
            if raw.len() > MAX_LINE {
                return Err(err("longer than 16 KiB"));
            }
            let line = raw.trim_matches([' ', '\t']);
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.chars().any(|c| is_unsafe_char(c) && c != '\t') {
                return Err(err("control characters, or others that are not visible"));
            }
            let Fields { principals: names, options, key_type, key } = Fields::of(line).map_err(err)?;
            let names = principals(names).map_err(err)?;
            let namespace_ok = options.map_or(Ok(true), namespace_allowed).map_err(|e| err(&e))?;
            if !holds_type(key, key_type) {
                return Err(err("the key is not one of the type that the line names"));
            }
            let key = PublicKey::from_openssh(&format!("{key_type} {key}"));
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
            if !usual_point(&key) {
                return Err(err("the key is not an uncompressed point of its curve"));
            }
            if !namespace_ok {
                signers.skipped_namespaces += 1;
                continue;
            }
            if weak(&key) {
                return Err(err("the key is weak (of small order): anyone can make signatures for it"));
            }
            if names.len() > MAX_PRINCIPALS {
                return Err(err("more than 64 principals"));
            }
            names.iter().try_for_each(|n| check_principal(n)).map_err(err)?;
            let principals: Vec<String> = names.into_iter().map(str::to_owned).collect();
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
    /// The principal the signature was checked for: a label from the
    /// allowed-signers file, not a person.
    pub signer: String,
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
            "signed by {} with {} key {}, namespace {NAMESPACE}, {}",
            safe_text(&self.signer, MAX_PRINCIPAL),
            self.key_type,
            self.fingerprint,
            self.hash
        )
    }
}

/// Verify the SSHSIG signature in `sig_pem` (an armoured `-----BEGIN SSH
/// SIGNATURE-----` file) over `message`, made for [`NAMESPACE`] by `signer`:
/// one entry of `signers` must hold the key and that exact principal, as
/// with `ssh-keygen -Y verify -I`. Every failure is an `Err` with the reason.
pub fn verify_sshsig(message: &[u8], sig_pem: &[u8], signers: &AllowedSigners, signer: &str) -> Result<Verified, String> {
    refuse_private_key("the signature file", sig_pem).map_err(|e| format!("{e} (refused)"))?;
    // OpenSSH looks for the armour at the first byte; `ssh-key` skips text
    // before it.
    let begin = [&b"-----BEGIN SSH SIGNATURE-----\n"[..], b"-----BEGIN SSH SIGNATURE-----\r\n"];
    if !begin.iter().any(|b| sig_pem.starts_with(b)) {
        return Err("the signature file does not start with an SSH signature".into());
    }
    let sig = SshSig::from_pem(sig_pem).map_err(|_| "the signature file is not a valid SSH signature".to_string())?;
    // The version is outside the signed data, and `ssh-key` (like OpenSSH)
    // accepts any version up to 1. Only version 1 exists, so anything else
    // is an altered signature file.
    if sig.version() != 1 {
        return Err("the signature file is not a version 1 SSH signature".into());
    }
    // Signed, but without a meaning today: whoever filled it in wanted to say
    // something that this check would drop. OpenSSH refuses it too.
    if !sig.reserved().is_empty() {
        return Err("the signature has data in its reserved field".into());
    }
    if sig.namespace() != NAMESPACE {
        return Err(format!("the signature was made for namespace '{}', not '{NAMESPACE}'", safe_text(sig.namespace(), 64)));
    }
    let key_type = match sig.algorithm() {
        Algorithm::Ed25519 => "ED25519",
        Algorithm::Ecdsa { curve: EcdsaCurve::NistP256 } => "ECDSA-P256",
        _ => return Err("the signature's key type is not supported (Ed25519 and ECDSA P-256 only)".into()),
    };
    let matching: Vec<&AllowedSigner> = signers.entries.iter().filter(|e| e.key.key_data() == sig.public_key()).collect();
    if matching.is_empty() {
        return Err("the signing key is not in the allowed signers (for this namespace)".into());
    }
    let Some(entry) = matching.iter().find(|e| e.principals.iter().any(|p| p == signer)) else {
        return Err(format!("the signing key is in the allowed signers, but not for signer '{}'", safe_text(signer, MAX_PRINCIPAL)));
    };
    entry
        .key
        .verify(NAMESPACE, message, &sig)
        .map_err(|_| "the signature does not verify: the signed bytes differ, or the signature was altered".to_string())?;
    Ok(Verified {
        signer: signer.to_owned(),
        key_type,
        fingerprint: entry.key.fingerprint(HashAlg::Sha256).to_string(),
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

    const ALICE: &str = "alice@example.test";
    const BOB: &str = "bob@example.test";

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
        let check = |d: &Digests| check_statement(a.to_json().as_bytes(), b"{\"tool\":\"aegisq\"}", &d.sha256);
        assert_eq!(check(&a.subject[0].digest).unwrap(), "r.json");
        assert!(check(&b.subject[0].digest).is_err());
    }

    #[test]
    fn a_dsse_envelope_is_written_but_not_verified() {
        // Its signatures are the envelope's own, over other bytes, and AegisQ
        // does not check those: accepting it would suggest it had.
        let s = statement("r.json", b"x", None, true).to_json();
        let e = dsse_envelope(&s);
        let refused = |doc: &str| check_statement(doc.as_bytes(), b"x", &sha256_hex(b"x")).unwrap_err();
        assert!(refused(&e).contains("DSSE envelope, and AegisQ does not verify DSSE signatures"), "{}", refused(&e));
        // One document with both readings has none.
        for member in ["\"payload\": \"\"", "\"payloadType\": \"x\"", "\"signatures\": []"] {
            assert!(refused(&s.replacen('{', &format!("{{ {member},"), 1)).contains("DSSE"), "{member}");
        }
    }

    #[test]
    fn a_statement_has_one_reading_and_fits_the_report() {
        let report = br#"{"tool":"aegisq","schema_version":"1","version":"1.0.0"}"#;
        let digest = sha256_hex(report);
        let other = sha256_hex(b"another report");
        let good = statement("r.json", report, None, false).to_json();
        let check = |doc: &str| check_statement(doc.as_bytes(), report, &digest);
        assert_eq!(check(&good).unwrap(), "r.json");
        let hex = "0".repeat(64);
        assert!(check(&good.replace("\"policy_sha256\": null", &format!("\"policy_sha256\": \"{hex}\""))).is_ok());
        assert!(check(&good.replace("\"reproducible\": false", "\"reproducible\": true")).is_ok());
        // Unknown fields of the statement and of its subject are ignored, as
        // in-toto asks of a consumer.
        assert!(check(&good.replacen('{', "{ \"note\": {\"a\": [1, 2.5, -3, true, null]},", 1)).is_ok());
        assert!(check(&good.replace("\"name\"", "\"uri\": \"u\", \"name\"")).is_ok());

        let sha = format!("\"sha256\": \"{digest}\"");
        for (what, from, to) in [
            ("two digests, the report's last", sha.as_str(), format!("\"sha256\": \"{other}\", {sha}")),
            ("two digests, the report's first", &sha, format!("{sha}, \"sha256\": \"{other}\"")),
            ("an escaped spelling of the same key", &sha, format!("\"sha\\u0032\\u0035\\u0036\": \"{other}\", {sha}")),
            ("two predicates", "\"predicate\": {", "\"predicate\": {}, \"predicate\": {".into()),
            ("two predicate types", "\"predicateType\"", format!("\"predicateType\": \"{PREDICATE_TYPE}\", \"predicateType\"")),
            ("two types", "\"_type\"", "\"_type\": \"x\", \"_type\"".into()),
            ("two subjects keys", "\"subject\"", "\"subject\": [], \"subject\"".into()),
            ("a repeated key in a field nobody reads", "\"_type\"", "\"x\": [{\"a\": 1, \"a\": 2}], \"_type\"".into()),
        ] {
            let doc = good.replacen(from, &to, 1);
            assert_ne!(doc, good, "{what}");
            assert!(check(&doc).unwrap_err().contains("repeated"), "{what}: {:?}", check(&doc));
        }

        for (what, from, to) in [
            ("another algorithm beside it", sha.as_str(), format!("{sha}, \"sha512\": \"{hex}{hex}\"")),
            ("upper case", &digest, digest.to_uppercase()),
            ("a short digest", &digest, digest[..40].into()),
            ("a digest in an array", &format!("{{\n        {sha}\n      }}"), format!("[\"{digest}\"]")),
            ("two subjects", "\"subject\": [", format!("\"subject\": [{{\"name\":\"other\",\"digest\":{{\"sha256\":\"{other}\"}}}},")),
            ("no name", "\"name\": \"r.json\",", String::new()),
            ("an empty name", "\"r.json\"", "\"\"".into()),
            ("no predicate", "\"predicate\"", "\"was\"".into()),
            ("another review state", "UNREVIEWED", "APPROVED".into()),
            ("another tool", "\"tool\": \"aegisq\"", "\"tool\": \"other\"".into()),
            ("a field the predicate does not have", "\"tool\"", "\"approvedForDeployment\": true, \"tool\"".into()),
            ("a field missing", "\"policy_sha256\": null,", String::new()),
            ("another report format", "aegisq-json", "cyclonedx".into()),
            ("another schema version", "\"report_schema_version\": \"1\"", "\"report_schema_version\": \"2\"".into()),
            ("no report version", "\"report_tool_version\": \"1.0.0\"", "\"report_tool_version\": null".into()),
            ("an odd policy digest", "\"policy_sha256\": null", "\"policy_sha256\": \"none\"".into()),
            ("reproducible as text", "\"reproducible\": false", "\"reproducible\": \"false\"".into()),
            (
                "an odd tool version",
                &format!("\"tool_version\": \"{}\"", env!("CARGO_PKG_VERSION")),
                "\"tool_version\": \"1 (approved)\"".into(),
            ),
        ] {
            let doc = good.replacen(from, &to, 1);
            assert_ne!(doc, good, "{what}");
            assert!(serde_json::from_str::<serde_json::Value>(&doc).is_ok(), "{what}: the test document is JSON");
            let e = check(&doc).expect_err(what);
            assert!(!e.contains("approvedForDeployment") && !e.contains("APPROVED"), "nothing of the document is repeated: {e}");
        }
        // The typed parser of an earlier version read arrays as objects.
        let array = format!("[\"{STATEMENT_TYPE}\", \"{PREDICATE_TYPE}\", [[[\"{digest}\"]]]]");
        assert!(check(&array).is_err());
        assert!(check(&format!("{good}{{}}")).is_err(), "text after the document");
        assert!(check(&format!("{}{}", "[".repeat(100_000), "]".repeat(100_000))).is_err(), "deep nesting is an error");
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
            assert!(check_statement(bad.as_bytes(), b"x", &digest).is_err(), "{bad}");
        }
        // JSON is UTF-8 (RFC 8259): bytes that are not are refused even in a
        // field AegisQ does not read, where serde_json would skip them
        // unchecked and a stricter reader would refuse the statement (found
        // by the attest_verify fuzz target:
        // fuzz/corpus/attest_verify/regression-statement-not-utf8).
        let mut not_utf8 = s.clone().into_bytes();
        not_utf8.insert(s.find("UNREVIEWED").unwrap() + 2, 0xb6);
        assert!(check_statement(&not_utf8, b"x", &digest).unwrap_err().contains("UTF-8"));
        // Every truncation (short of the final newline) is an error, never a
        // panic.
        for i in 0..s.trim_end().len() {
            assert!(check_statement(&s.as_bytes()[..i], b"x", &digest).is_err());
        }
    }

    #[test]
    fn fixture_signatures_verify_and_tampering_fails() {
        let s = signers();
        assert_eq!(s.entries.len(), 2);
        let before = read("before.json");
        let v = verify_sshsig(&before, &read("before.json.sig"), &s, ALICE).unwrap();
        assert_eq!((v.key_type, v.signer.as_str()), ("ED25519", ALICE));
        assert!(v.fingerprint.starts_with("SHA256:"));
        let after = read("after.json");
        assert_eq!(verify_sshsig(&after, &read("after.json.sig"), &s, BOB).unwrap().key_type, "ECDSA-P256");
        assert!(verify_sshsig(&after, &read("before.json.sig"), &s, ALICE).is_err());
        assert!(verify_sshsig(&before, &read("before.json.mallory.sig"), &s, ALICE).unwrap_err().contains("not in the allowed signers"));
        assert!(verify_sshsig(&before, &read("before.json.other-namespace.sig"), &s, ALICE).unwrap_err().contains("namespace"));
    }

    #[test]
    fn one_entry_must_hold_the_key_and_the_principal() {
        let (before, sig) = (read("before.json"), read("before.json.sig"));
        let key = |n: &str| String::from_utf8(read(&format!("{n}.pub"))).unwrap().trim().to_string();
        let verify = |file: &str, who: &str| verify_sshsig(&before, &sig, &AllowedSigners::parse(file.as_bytes()).unwrap(), who);
        let two = format!("a@x,b@x {}\nc@x {}\n", key("alice"), key("mallory"));
        assert_eq!(verify(&two, "a@x").unwrap().signer, "a@x");
        assert_eq!(verify(&two, "b@x").unwrap().signer, "b@x");
        for other in ["c@x", "A@x", "a@x ", "a@x,b@x", "", "*", "a"] {
            assert!(verify(&two, other).unwrap_err().contains("not for signer"), "{other:?}");
        }
        // The same key on two lines: each vouches for its own principals.
        let split = format!("a@x {0}\nb@x namespaces=\"git\" {0}\n", key("alice"));
        assert!(verify(&split, "a@x").is_ok());
        assert!(verify(&split, "b@x").is_err(), "that line allows the key for git only");
    }

    #[test]
    fn a_signature_file_is_the_armour_from_its_first_byte() {
        let s = signers();
        let (before, sig) = (read("before.json"), String::from_utf8(read("before.json.sig")).unwrap());
        let verify = |sig: &str| verify_sshsig(&before, sig.as_bytes(), &s, ALICE);
        assert!(verify(&sig).is_ok());
        assert!(verify(&sig.replace('\n', "\r\n")).is_ok(), "a checkout with CRLF");
        for bad in
            [format!("\n{sig}"), format!("approved by all\n{sig}"), sig.replace('\n', "\r"), format!(" {sig}"), format!("\u{feff}{sig}")]
        {
            assert!(verify(&bad).unwrap_err().contains("does not start with an SSH signature"), "{bad:?}");
        }
        // Data in the reserved field, where OpenSSH requires none.
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD;
        let body: String = sig.lines().filter(|l| !l.starts_with("-----")).collect();
        let mut blob = b64.decode(body).unwrap();
        let at = blob.windows(NAMESPACE.len()).position(|w| w == NAMESPACE.as_bytes()).unwrap() + NAMESPACE.len();
        assert_eq!(blob[at..at + 4], [0, 0, 0, 0]);
        blob[at + 3] = 2;
        blob.splice(at + 4..at + 4, *b"ok");
        let lines: Vec<String> = b64.encode(blob).as_bytes().chunks(70).map(|c| String::from_utf8(c.to_vec()).unwrap()).collect();
        let reserved = format!("-----BEGIN SSH SIGNATURE-----\n{}\n-----END SSH SIGNATURE-----\n", lines.join("\n"));
        assert!(verify(&reserved).unwrap_err().contains("reserved field"), "{:?}", verify(&reserved));
    }

    #[test]
    fn weak_ed25519_keys_are_refused() {
        // With a key of small order, R = the identity and S = 0 is a valid
        // signature of any or many messages, made without a private key.
        use base64::Engine;
        let line = |point: [u8; 32]| {
            let mut blob = b"\0\0\0\x0bssh-ed25519\0\0\0\x20".to_vec();
            blob.extend(point);
            format!("a@x ssh-ed25519 {}", base64::engine::general_purpose::STANDARD.encode(blob))
        };
        let mut identity = [0; 32];
        identity[0] = 1;
        let mut order_two = [0xff; 32];
        (order_two[0], order_two[31]) = (0xec, 0x7f);
        let mut order_four = [0; 32];
        order_four[31] = 0x80;
        for point in [identity, order_two, [0; 32], order_four] {
            let e = AllowedSigners::parse(line(point).as_bytes()).unwrap_err();
            assert!(e.contains("line 1") && e.contains("weak"), "{point:x?}: {e}");
        }
    }

    /// The base64 of an OpenSSH public key of this type.
    fn blob(key_type: &str, rest: &[u8]) -> String {
        use base64::Engine;
        let len = u32::try_from(key_type.len()).unwrap().to_be_bytes();
        base64::engine::general_purpose::STANDARD.encode([&len, key_type.as_bytes(), rest].concat())
    }

    /// C2b-5: a line that OpenSSH calls invalid is an error here too, not a
    /// line with another kind of key.
    #[test]
    fn a_key_is_of_the_type_its_line_names() {
        let alice = String::from_utf8(read("alice.pub")).unwrap();
        let ed25519 = alice.split(' ').nth(1).unwrap();
        for line in [
            format!("a@x ssh-rsa ssh-ed25519 {ed25519}"),
            format!("a@x mldsaXX ssh-ed25519 {ed25519}"),
            format!("a@x ssh-mldsaXX ssh-ed25519 {ed25519}"),
            format!("a@x ssh-rsa {ed25519}"),
            format!("a@x ssh-ed25519 {}", blob("ssh-rsa", b"")),
            "a@x ssh-rsa AAAA".into(),
            "a@x ssh-rsa //////////8=".into(),
        ] {
            let e = AllowedSigners::parse(line.as_bytes()).expect_err(&line);
            assert!(e.starts_with("allowed-signers line 1: "), "{e}");
        }
    }

    /// C2b-5: OpenSSH refuses a compressed P-256 key, and one that is no
    /// point of the curve never verifies anything.
    #[test]
    fn a_p256_key_is_an_uncompressed_point() {
        use base64::Engine;
        let bob = String::from_utf8(read("bob.pub")).unwrap();
        let good = base64::engine::general_purpose::STANDARD.decode(bob.split(' ').nth(1).unwrap()).unwrap();
        let (head, point) = good.split_at(good.len() - 65);
        let line = |point: &[u8]| {
            let mut key = head[..head.len() - 4].to_vec();
            key.extend(u32::try_from(point.len()).unwrap().to_be_bytes());
            key.extend(point);
            format!("a@x ecdsa-sha2-nistp256 {}", base64::engine::general_purpose::STANDARD.encode(key))
        };
        assert_eq!(AllowedSigners::parse(line(point).as_bytes()).unwrap().entries.len(), 1);
        let compressed = [&[2 + (point[64] & 1)], &point[1..33]].concat();
        let mut off = point.to_vec();
        off[64] ^= 1;
        for (what, point) in
            [("compressed", compressed), ("off the curve", off), ("the identity", vec![0]), ("x only", point[1..33].to_vec())]
        {
            assert!(AllowedSigners::parse(line(&point).as_bytes()).is_err(), "{what}");
        }
    }

    /// C2b-1: Go's `encoding/json` takes a key in another case for the field
    /// itself, and the last one wins.
    #[test]
    fn a_key_in_another_case_is_a_second_reading() {
        let report = br#"{"tool":"aegisq"}"#;
        let digest = sha256_hex(report);
        let good = statement("r.json", report, None, false).to_json();
        let check = |doc: &str| check_statement(doc.as_bytes(), report, &digest);
        let other = format!("[{{\"name\": \"other.json\", \"digest\": {{\"sha256\": \"{}\"}}}}]", sha256_hex(b"other"));
        for key in [
            "Subject",
            "SUBJECT",
            "\u{17f}ubject",
            "\\u017fubject",
            "_Type",
            "PredicateType",
            "predicatetype",
            "Predicate",
            "Payload",
            "payloadtype",
            "Signature\u{17f}",
        ] {
            let doc = good.replacen('{', &format!("{{\"{key}\": {other},"), 1);
            let e = check(&doc).expect_err(key);
            assert!(e.contains("differ only in case") || e.contains("but for the case"), "{key}: {e}");
            assert!(!e.contains(key), "{e}");
        }
        for key in ["Name", "Digest", "dige\u{17f}t"] {
            let doc = good.replacen("\"name\"", &format!("\"{key}\": {{}}, \"name\""), 1);
            assert!(check(&doc).unwrap_err().contains("differ only in case"), "{key}");
            // Also alone, where this reader finds the field missing.
            let doc = good.replacen(&format!("\"{}\"", folded(key)), &format!("\"{key}\""), 1);
            assert!(check(&doc).unwrap_err().contains("but for the case"), "{key}");
        }
        assert!(check(&good.replacen('{', "{\"note\": [{\"a\": 1, \"A\": 2}],", 1)).is_err(), "at any depth");
        for doc in [good.replace("\"sha256\"", "\"SHA256\""), good.replace("\"tool\"", "\"Tool\"")] {
            assert!(check(&doc).is_err());
        }
        assert!(check(&good.replacen('{', "{\"subjects\": 1, \"types\": {\"a\": 1, \"b\": 2},", 1)).is_ok());
    }

    /// CA-1: the names of the fields come from the schemas once, and not for
    /// each line of a file. The time of one build is the measure.
    #[test]
    fn many_lines_build_the_schemas_once() {
        use std::time::{Duration, Instant};
        let time = |run: &dyn Fn()| {
            let start = Instant::now();
            run();
            start.elapsed()
        };
        let lines = "{}\n".repeat(400);
        let (mut one, mut all) = (Duration::MAX, Duration::MAX);
        for _ in 0..8 {
            one = one.min(time(&|| drop(crate::schema::report_fields())));
            all = all.min(time(&|| check_signed_file(lines.as_bytes()).unwrap()));
            if all < one * 100 {
                return;
            }
        }
        panic!("400 lines take {all:?}, one build of the schemas {one:?}");
    }

    /// C2b-9, C2b-10: the head of a report is read from an object, and a
    /// value in it that is no version is not held.
    #[test]
    fn the_head_of_a_report_is_short_text_in_an_object() {
        let format = |report: &str| {
            let p = predicate(report.as_bytes(), None, false);
            (p.report_format, p.report_schema_version, p.report_tool_version)
        };
        let none = |f: &str| (f.to_string(), None, None);
        assert_eq!(format(r#"["aegisq", "1", "1.0", null, null]"#), none("other"));
        assert_eq!(format(r#"{"tool": "aegisq", "schema_version": [{"a": "1"}], "version": {"b": 1.5}}"#), none("aegisq-json"));
        assert_eq!(format(&format!(r#"{{"tool": "aegisq", "version": "{}"}}"#, "1".repeat(65))), none("aegisq-json"));
        assert_eq!(format(r#"{"$schema": 1, "version": "2.1.0", "runs": []}"#), none("sarif"));
        // CB-1, CB-9: `aegisq diff` reads the first two as a native report,
        // and the last as a CBOM.
        assert_eq!(format(r#"{"tool": ["aegisq"], "runs": []}"#), none("other"));
        assert_eq!(format(r#"{"BomFormat": "CycloneDX", "runs": []}"#), none("other"));
        assert_eq!(format(r#"{"tool": "aegisq", "bomFormat": "CycloneDX"}"#), none("cyclonedx"));
        assert_eq!(format(r#"{"tool": "aegisq", "bomFormat": "SPDX"}"#), none("other"));
        assert_eq!(format(r#"{"bomFormat": "CycloneDX", "version": 1}"#), none("cyclonedx"));
        for odd in ["1", "true", "null", "-1", "1.5", "{}", "[]", "\"\""] {
            assert_eq!(format(&format!(r#"{{"tool": "aegisq", "version": {odd}}}"#)), none("aegisq-json"), "{odd}");
        }
    }

    #[test]
    fn every_truncation_of_a_signature_fails_cleanly() {
        let s = signers();
        let before = read("before.json");
        let sig = read("before.json.sig");
        for i in 0..sig.len() - 1 {
            assert!(verify_sshsig(&before, &sig[..i], &s, ALICE).is_err(), "truncated at {i}");
        }
    }

    #[test]
    fn allowed_signers_parsing_is_bounded_and_strict() {
        let alice = String::from_utf8(read("alice.pub")).unwrap();
        let alice = alice.trim();
        let ok = |text: &str| AllowedSigners::parse(text.as_bytes()).unwrap();
        assert_eq!(ok("").entries.len(), 0);
        assert_eq!(ok(&format!("\"a@x,b@x\" {alice}")).entries[0].principals, ["a@x", "b@x"]);
        assert_eq!(ok(&format!("a@x\t \t{}  it's \"a comment", alice.replace("ssh-ed25519 ", "ssh-ed25519\t"))).entries.len(), 1);
        assert_eq!(ok(&format!("a@x namespaces=\"git\" {alice}")).skipped_namespaces, 1);
        for other in [
            "ssh-rsa",
            "ssh-ed25519-cert-v01@openssh.com",
            "sk-ssh-ed25519@openssh.com",
            "sk-ssh-ed25519-cert-v01@openssh.com",
            "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
            "ecdsa-sha2-nistp384",
            "ssh-mldsa-65",
        ] {
            assert_eq!(ok(&format!("*@x {other} {}", blob(other, b"\0\0\0\x03\x01\0\x01"))).skipped_key_types, 1, "{other}");
        }
        assert_eq!(ok(&format!("*@x rsa-sha2-256 {}", blob("ssh-rsa", b"\0"))).skipped_key_types, 1);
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
            // A quote inside the first field: OpenSSH ends the principals at
            // it and reads the option after it, which must not be lost here.
            format!("\"alice\"namespaces=\"git\" {alice}"),
            format!("\"a@x\",cert-authority {alice}"),
            format!("a@x\"namespaces=\"git {alice}"),
            format!("\"a@x\"\"b@x\" {alice}"),
            format!("\"\" {alice}"),
            // OpenSSH compares namespaces with their spaces.
            format!("a@x namespaces=\"git, aegisq-report\" {alice}"),
            format!("a@x namespaces=\"aegisq-report \" {alice}"),
            format!("a@x namespaces=\"{}\" {alice}", "n".repeat(257)),
            // White space that does not end a field for OpenSSH, and what a
            // reader of the file cannot see.
            format!("a@x\u{a0}namespaces=\"git\" {alice}"),
            format!("a@x\u{2003}b@x {alice}"),
            format!("a@x\u{200b} {alice}"),
            format!("a@x\u{202e} {alice}"),
            format!("a@x\u{b} {alice}"),
            format!("a\\@x {alice}"),
            // Principals that could never match, or would match too much.
            format!("*@x {alice}"),
            format!("a@x,!b@x {alice}"),
            format!("a?x {alice}"),
            format!("a@x,,b@x {alice}"),
            format!("\"a@x, b@x\" {alice}"),
            format!("{} {alice}", "p".repeat(257)),
            format!("{} {alice}", vec!["a@x"; MAX_PRINCIPALS + 1].join(",")),
        ] {
            let e = AllowedSigners::parse(bad.as_bytes()).unwrap_err();
            assert!(e.starts_with("allowed-signers line 1:"), "{bad}: {e}");
        }
        assert!(AllowedSigners::parse(b"\xff\xfe").is_err());
        assert!(AllowedSigners::parse(format!("\u{feff}# a comment\na@x {alice}\n").as_bytes()).unwrap_err().contains("byte-order mark"));
        // Option names compare without case and namespaces with case, as in
        // OpenSSH (found by the attest_allowed_signers fuzz target:
        // fuzz/corpus/attest_allowed_signers/regression-namespace-case).
        assert_eq!(ok(&format!("a@x NameSpaces=\"aegisq-report\" {alice}")).entries.len(), 1);
        for other in ["AegisQ-Report", "git,aEgisq-report", "AEGISQ-REPORT"] {
            let s = ok(&format!("a@x namespaces=\"{other}\" {alice}"));
            assert_eq!((s.entries.len(), s.skipped_namespaces), (0, 1), "{other}");
        }
        for key in
            ["-----BEGIN OPENSSH PRIVATE KEY-----\n", "-----BEGIN PGP PRIVATE KEY BLOCK-----\n", "PuTTY-User-Key-File-3: ssh-ed25519\n"]
        {
            assert!(AllowedSigners::parse(key.as_bytes()).unwrap_err().contains("private key"));
            assert!(refuse_private_key_file("the report", key.as_bytes()).unwrap_err().contains("private key"));
            assert!(refuse_private_key_file("the report", format!("\r\n {key}").as_bytes()).is_err());
            // A report may quote such a header.
            assert!(refuse_private_key_file("the report", format!("{{\"evidence\": \"{}\"}}", key.trim()).as_bytes()).is_ok());
        }
    }
}
