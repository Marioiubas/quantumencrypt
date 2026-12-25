//! Certificates and key material.
//!
//! Safety rule: **what is labelled a private key is never decoded.** Private
//! keys are recognised from their PEM, OpenSSH or PuTTY header alone, in DER
//! from the tags of their outer structure, or by another shape (`shapes.rs`),
//! and only the header or the format's name is recorded. Certificates and
//! public keys are parsed fully, since they are public by design. A private
//! key under a public label (`BEGIN CERTIFICATE`) has to be decoded to tell;
//! it is then reported as a private key, and nothing of its content is kept
//! either.

use ::time::format_description::well_known::Rfc3339;
use ::time::OffsetDateTime;
use aegisq_core::algorithm::{self as alg, Algorithm};
use aegisq_core::{AssetKind, CertificateInfo, Finding, KeyMaterialKind, Location, Usage};
use base64::Engine;
use std::sync::LazyLock;
use x509_parser::prelude::*;

mod shapes;

pub(crate) use shapes::{read_openpgp, read_other_keys, read_windows_key};

fn loc(path: &str, line: usize) -> Location {
    Location { path: path.to_string(), line: Some(line) }
}

/// What a `SubjectPublicKeyInfo` says about its key.
struct Spki {
    algorithm: Option<Algorithm>,
    bits: Option<u32>,
    /// Why the key was not read in full, naming the OID.
    unread: Option<String>,
}

/// The size of a curve's field, which every curve name in use carries:
/// `nist/P-521`, `brainpool/brainpoolP320r1`, `other/sm2p256v1`. Its strength
/// is rounded to a level and does not give the size.
fn field_size(curve: &str) -> Option<u32> {
    curve.split(|c: char| !c.is_ascii_digit()).filter_map(|n| n.parse().ok()).max()
}

/// Algorithm for a SubjectPublicKeyInfo, plus key size in bits when known.
fn spki_algorithm(spki: &SubjectPublicKeyInfo) -> Spki {
    let oid = spki.algorithm.algorithm.to_id_string();
    match oid.as_str() {
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => {
            // Both hold an `RSAPublicKey` (RFC 3279 and RFC 4055);
            // `spki.parsed()` reads it for the first only.
            let bits = rsa_pkcs1_public_bits(&spki.subject_public_key.data);
            let unread = bits.is_none().then(|| UNDECODED.to_string());
            Spki { algorithm: Some(alg::rsa(bits)), bits, unread }
        }
        "1.2.840.10045.2.1" => {
            let curve = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| (p.tag() == x509_parser::der_parser::asn1_rs::Tag::Oid).then(|| p.as_oid().ok())?)
                .map(|o| o.to_id_string());
            let a = alg::ec_public_key(curve.as_deref().unwrap_or_default());
            let bits = a.curve.as_deref().and_then(field_size);
            let unread = a.curve.is_none().then(|| match &curve {
                Some(oid) => format!("the key is on a curve AegisQ does not know (OID {oid}): its size is not known"),
                None => "the key gives its curve as explicit parameters, or not at all: its size is not known".to_string(),
            });
            Spki { algorithm: Some(a), bits, unread }
        }
        "1.2.840.10040.4.1" => {
            // `Dss-Parms ::= SEQUENCE { p, q, g }`, left out where the key
            // has those of its issuer (RFC 3279 section 2.3.2).
            let parameters = spki.algorithm.parameters.as_ref().filter(|p| p.tag() == x509_parser::der_parser::asn1_rs::Tag::Sequence);
            let bits = parameters.and_then(|p| der_object(p.data)).filter(|p| p.tag == 0x02).and_then(|p| ssh_modulus_bits(p.content));
            let unread = bits.is_none().then(|| "the DSA key does not give its parameters: its size is not known".to_string());
            Spki { algorithm: Some(alg::dsa(bits)), bits, unread }
        }
        other => {
            let algorithm = alg::from_oid(other).and_then(|v| v.into_iter().next());
            let unread = algorithm.is_none().then(|| format!("unrecognised public key algorithm OID {other}"));
            Spki { algorithm, bits: None, unread }
        }
    }
}

fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&Rfc3339).unwrap_or_default()
}

/// The finding for a certificate, and whether its key was read in full.
fn certificate_finding(path: &str, line: usize, cert: &X509Certificate, format: &str, now: OffsetDateTime) -> (Finding, bool) {
    let Spki { algorithm: pk_alg, bits: pk_bits, unread } = spki_algorithm(cert.public_key());
    let sig_oid = cert.signature_algorithm.algorithm.to_id_string();
    let mut sig = alg::from_oid(&sig_oid);
    // RSASSA-PSS names its digest in its parameters (RFC 4055 section 3.1),
    // and leaving it out means SHA-1.
    let mut digest_note = None;
    if sig_oid == "1.2.840.113549.1.1.10" {
        let params = cert.signature_algorithm.parameters.as_ref();
        let params = params.and_then(|p| x509_parser::signature_algorithm::RsaSsaPssParams::try_from(p).ok());
        let oid = params.map(|p| p.hash_algorithm_oid().to_id_string());
        match oid.as_deref().map(|o| (o, alg::hash_from_oid(o))) {
            Some((_, Some(digest))) => sig.iter_mut().for_each(|v| v.push(digest.clone())),
            Some((oid, None)) => digest_note = Some(format!("the digest of the RSASSA-PSS signature is not known: OID {oid}")),
            None => digest_note = Some("the parameters of the RSASSA-PSS signature could not be read: its digest is not known".into()),
        }
    }
    let mut sig_alg = sig.as_ref().and_then(|v| v.first().cloned());
    // A weak digest inside the signature algorithm (sha1WithRSA) dominates.
    if let Some(weak) = sig.as_ref().and_then(|v| v.iter().find(|a| a.status == aegisq_core::QuantumStatus::ClassicallyBroken)) {
        if let Some(s) = sig_alg.as_mut() {
            s.status = weak.status;
            s.name = format!("{}-with-{}", s.name, weak.name);
        }
    }
    let not_before = cert.validity().not_before.to_datetime();
    let not_after = cert.validity().not_after.to_datetime();
    let remaining_years = (not_after - now).as_seconds_f64() / (365.25 * 86400.0);
    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();
    let info = CertificateInfo {
        self_signed: subject == issuer,
        subject: subject.clone(),
        issuer,
        not_before: rfc3339(not_before),
        not_after: rfc3339(not_after),
        remaining_years,
        is_ca: cert.is_ca(),
        signature_algorithm: sig_alg.clone(),
        public_key_algorithm: pk_alg.clone(),
        public_key_bits: pk_bits,
        format: format.to_string(),
    };
    // A key of an unknown kind: a certificate is at most as good as its
    // signature, so a weak one still counts, but a strong one says nothing
    // about the key.
    let weak =
        |a: &Algorithm| matches!(a.status, aegisq_core::QuantumStatus::ClassicallyBroken | aegisq_core::QuantumStatus::QuantumVulnerable);
    let from_signature = pk_alg.is_none() && sig_alg.as_ref().is_some_and(weak);
    let primary = pk_alg.or(sig_alg.filter(weak));
    let mut f = Finding::new(AssetKind::Certificate(Box::new(info)), primary, Usage::Authentication, loc(path, line), "x509.certificate")
        .with_evidence(&format!("subject: {subject}"));
    if sig.is_none() {
        f = f.with_note(format!("unrecognised signature algorithm OID {sig_oid}"));
    }
    if let Some(note) = digest_note {
        f = f.with_note(note);
    }
    let read = unread.is_none();
    if let Some(why) = unread {
        f = f.with_note(why);
    }
    if from_signature {
        f = f.with_note("the algorithm shown is the one of the certificate's signature, not of its key");
    }
    (f, read)
}

/// The longest private key label repeated in a finding. The labels in use are
/// far shorter; a longer one would not fit in the evidence, which would then
/// end inside the label instead of with the header's dashes.
const MAX_LABEL: usize = 64;

fn private_key_format(prefix: &str) -> (String, Option<Algorithm>) {
    match prefix.trim() {
        "RSA" => ("PKCS#1 RSA".into(), Some(alg::rsa(None))),
        "EC" => ("SEC1 EC".into(), Some(alg::ecdsa(None))),
        "DSA" => ("DSA".into(), Some(alg::dsa(None))),
        "OPENSSH" => ("OpenSSH".into(), None),
        "ENCRYPTED" => ("PKCS#8 (encrypted)".into(), None),
        "" => ("PKCS#8".into(), None),
        "PGP" => ("OpenPGP".into(), None),
        other => (other.to_string(), None),
    }
}

/// The most findings from the PEM blocks, or the DER objects, of one file.
/// Without a limit, 2 MiB of headers give a report of 138 MB. The rest is
/// counted as not analysed.
pub(crate) const MAX_FINDINGS: usize = 2000;

const BEGIN: &str = "-----BEGIN ";
const END: &str = "-----END ";

/// What the PEM or DER rules read.
#[derive(Default)]
pub(crate) struct Read {
    pub findings: Vec<Finding>,
    /// All the headers, or objects, in the file.
    pub blocks: usize,
    /// Those not read, or not in full.
    pub unread: usize,
    /// Those of `unread` that hold data. A document or source code can quote
    /// a header without any.
    pub unread_data: usize,
}

/// Scan text for certificates, PEM public keys and private key headers.
pub fn scan_pem_text(path: &str, text: &str, now: OffsetDateTime) -> Vec<Finding> {
    read_pem_text(path, text, now).findings
}

/// The label of a PEM header, whose `-----BEGIN ` ends just before `rest`:
/// letters, digits and the punctuation of labels in use, then five dashes.
/// A pattern for headers (`BEGIN .* PRIVATE KEY`) is none.
fn pem_label(rest: &str) -> Option<&str> {
    let b = rest.as_bytes();
    let of_label = |c: &u8| c.is_ascii_alphanumeric() || matches!(c, b' ' | b'-' | b'_' | b'/' | b'.' | b'#');
    // To the first five dashes only: a line can hold headers without end.
    let end = b.windows(5).position(|w| w == b"-----" || !of_label(&w[0])).filter(|&i| of_label(&b[i]))?;
    (end > 0).then(|| &rest[..end])
}

/// How five dashes, the space of a header, and the joint of a string literal
/// in two parts can be written.
macro_rules! dashes {
    () => {
        r"(?:-|\\+u002[dD]|\\+x2[dD]|&#45;|%2[dD]){5}"
    };
}
macro_rules! joint {
    () => {
        r#"(?:["'`][ \t\r\n+.,&\\]{0,80}[bBrRuUfF]{0,2}["'`])"#
    };
}

/// The start of a PEM header, up to its label: as written, and as it is in a
/// literal in two parts, an escape, a URL or HTML.
static HEADER: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(concat!(dashes!(), joint!(), "?BEGIN", joint!(), "?(?: |%20|\\+)", joint!(), "?")).unwrap());

/// Whether there is a PEM header in `text`, however it is written.
pub(crate) fn has_pem_header(text: &str) -> bool {
    text.contains("BEGIN") && HEADER.is_match(text)
}

/// The label after a header's start and the length it is written in, dashes
/// included.
enum Label {
    Plain(String, usize),
    /// One that ends as a private key's does.
    Odd,
    /// No label: a pattern for headers, or words about one.
    None,
}

fn read_label(rest: &str) -> Label {
    static LABEL: LazyLock<regex::Regex> = LazyLock::new(|| {
        let part = concat!(r"(?:[A-Za-z0-9 _/.#+\x{80}-\x{10FFFF}-]|%20|", joint!(), ")+?");
        regex::Regex::new(&format!("^(?P<label>{part}){}", dashes!())).unwrap()
    });
    static JOINT: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(joint!()).unwrap());
    if let Some(label) = pem_label(rest) {
        return Label::Plain(label.into(), label.len() + "-----".len());
    }
    let head = &rest[..(0..=rest.len().min(1024)).rev().find(|&i| rest.is_char_boundary(i)).unwrap_or(0)];
    let Some(c) = LABEL.captures(head) else { return Label::None };
    let label = JOINT.replace_all(&c["label"], "").replace("%20", " ").replace('+', " ");
    if pem_label(&format!("{label}-----")) == Some(&label) {
        Label::Plain(label, c[0].len())
    } else if label.ends_with("PRIVATE KEY") {
        Label::Odd
    } else {
        Label::None
    }
}

/// Whether data follows a header whose label is none AegisQ knows how to
/// read: its closing dashes, and base64 at once after them.
fn data_follows(rest: &str) -> bool {
    static DATA: LazyLock<regex::Regex> = LazyLock::new(|| {
        let end = r#"\\+[nrt]|\\+[ux0]*[aAdD]|%0[aAdD]|&#1[03];|<br */?>|["'`][bBrRuUfF]{0,2}["'`]|[^A-Za-z0-9]"#;
        regex::Regex::new(&format!("^[^\r\n]{{1,200}}?{}(?:{end}){{0,80}}[A-Za-z0-9+/]{{32}}", dashes!())).unwrap()
    });
    let end = (0..=rest.len().min(1024)).rev().find(|&i| rest.is_char_boundary(i)).unwrap_or(0);
    DATA.is_match(&rest[..end])
}

/// The text of a PEM block's body as base64: without line ends, also when
/// they are written as escapes, without the quotes and operators of a
/// literal in parts, comment signs, NUL bytes and backslashes.
fn pem_body(body: &str) -> String {
    static JOINTS: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r#"\\+[nrt]|["'`][\s+.,&\\]*(?:[bBrRuUfF]{0,2})["'`]"#).unwrap());
    JOINTS
        .replace_all(body, "")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || !(c.is_ascii() || c.is_whitespace()) || "+/=:-".contains(*c))
        .collect()
}

/// Whether a block's body holds data, and not words about a block or `...`.
fn has_data(body: &str, closed: bool) -> bool {
    let min = if closed { 16 } else { 32 };
    body.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=')))
        .any(|run| run.len() >= min && run.bytes().any(|c| c.is_ascii_uppercase() || c.is_ascii_digit()))
}

/// Whether there may be a key in an SSH public key file: anything but
/// comments and words.
pub(crate) fn may_hold_key(text: &str) -> bool {
    text.contains(|c: char| (c.is_control() && !c.is_whitespace()) || c == char::REPLACEMENT_CHARACTER)
        || text.lines().any(|l| !l.trim_start().starts_with('#') && has_data(l, true))
}

/// [`scan_pem_text`], with what was not read. One pass: a block ends at its
/// END line or at the next header, so a header that is only mentioned hides
/// nothing.
pub(crate) fn read_pem_text(path: &str, text: &str, now: OffsetDateTime) -> Read {
    let lenient = base64::engine::GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        base64::engine::GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent),
    );
    let mut read = Read::default();
    // In the order private keys, certificates, public keys, PKCS#1 keys.
    let mut found: [Vec<Finding>; 4] = Default::default();
    // Newlines before `counted`, counted on from the previous block, not
    // from the start of the text for every block (quadratic; AQ-16).
    let (mut counted, mut newlines) = (0usize, 0usize);
    let mut headers = HEADER.find_iter(text).map(|m| (m.start(), m.end())).peekable();
    while let Some((start, after)) = headers.next() {
        let next = headers.peek().map(|n| n.0);
        read.blocks += 1;
        let (label, written) = match read_label(&text[after..]) {
            Label::Plain(label, written) => (label, written),
            // The header is there, and the key with it: only its label can
            // not be shown.
            Label::Odd if data_follows(&text[after..next.unwrap_or(text.len())]) => ("(label not shown) PRIVATE KEY".to_string(), 0),
            Label::Odd | Label::None => {
                read.unread += 1;
                read.unread_data += usize::from(data_follows(&text[after..next.unwrap_or(text.len())]));
                continue;
            }
        };
        let label = label.as_str();
        if found.iter().map(Vec::len).sum::<usize>() >= MAX_FINDINGS {
            read.unread += 1;
            read.unread_data += 1;
            continue;
        }
        newlines += text.as_bytes()[counted..start].iter().filter(|&&b| b == b'\n').count();
        counted = start;
        if let Some(prefix) = label.strip_suffix(" BLOCK").unwrap_or(label).strip_suffix("PRIVATE KEY") {
            found[0].push(private_key(path, newlines + 1, prefix, &format!("{BEGIN}{label}-----")));
            continue;
        }
        let kind = match label {
            "CERTIFICATE" | "TRUSTED CERTIFICATE" | "X509 CERTIFICATE" => Some(1),
            "PUBLIC KEY" => Some(2),
            "RSA PUBLIC KEY" => Some(3),
            _ => None,
        };
        let body_start = after + written;
        let limit = next.unwrap_or(text.len());
        // A header inside the label's own dashes leaves no body.
        let body = text.get(body_start..limit).unwrap_or_default();
        let end = body.find(END);
        let body = &body[..end.unwrap_or(body.len())];
        let der = match kind {
            Some(_) if end.is_some() => lenient.decode(pem_body(body)).ok(),
            _ => None,
        };
        // As `text[..start].lines().count() + 1` gave: a header in the
        // middle of a line counts that line as one more.
        let mid_line = start > 0 && text.as_bytes()[start - 1] != b'\n';
        let at = loc(path, newlines + usize::from(mid_line) + 1);
        let whole = match (kind, der) {
            (Some(kind), Some(der)) => read_block(&at, label, kind, &der, now, &mut found),
            _ => false,
        };
        if !whole {
            read.unread += 1;
            read.unread_data += usize::from(has_data(&pem_or_raw(body), end.is_some()));
        }
    }
    read.findings = found.into_iter().flatten().collect();
    read
}

/// The findings for the decoded body of a certificate or public key block,
/// and whether all of it was read.
fn read_block(at: &Location, label: &str, kind: usize, der: &[u8], now: OffsetDateTime, found: &mut [Vec<Finding>; 4]) -> bool {
    let line = at.line.unwrap_or(1);
    let header = format!("{BEGIN}{label}-----");
    let public = |algorithm, format: &str| {
        let kind = AssetKind::KeyMaterial { kind: KeyMaterialKind::PublicKey, format: format.into() };
        Finding::new(kind, algorithm, Usage::Unknown, at.clone(), "pem.public-key").with_evidence(&header)
    };
    let (rest, whole) = match kind {
        1 => {
            let Ok((rest, cert)) = X509Certificate::from_der(der) else {
                return read_mislabelled(at, der, now, found);
            };
            let (f, whole) = certificate_finding(&at.path, line, &cert, "X.509 (PEM)", now);
            found[1].push(f);
            // OpenSSL writes the trust settings after the certificate.
            (if label == "TRUSTED CERTIFICATE" { &[][..] } else { rest }, whole)
        }
        2 => {
            let Ok((rest, spki)) = SubjectPublicKeyInfo::from_der(der) else {
                return read_mislabelled(at, der, now, found);
            };
            let key = spki_algorithm(&spki);
            let whole = key.unread.is_none();
            let mut f = public(key.algorithm, "SPKI (PEM)");
            if let Some(why) = key.unread {
                f = f.with_note(why);
            }
            found[2].push(f);
            (rest, whole)
        }
        _ => {
            let bits = rsa_pkcs1_public_bits(der);
            if bits.is_none() && read_mislabelled(at, der, now, found) {
                return true;
            }
            found[3].push(with_undecoded_note(public(Some(alg::rsa(bits)), "PKCS#1 RSA (PEM)")));
            let end = der_object(der).map_or(der.len(), |o| o.len);
            (&der[end..], bits.is_some())
        }
    };
    whole && (rest.is_empty() || read_mislabelled(at, rest, now, found))
}

/// Objects in a block that are not what its label says, or come after what
/// it says.
fn read_mislabelled(at: &Location, der: &[u8], now: OffsetDateTime, found: &mut [Vec<Finding>; 4]) -> bool {
    let read = read_der(&at.path, der, now);
    let whole = !read.findings.is_empty() && read.unread == 0;
    for mut f in read.findings {
        f.location = at.clone();
        found[1].push(f.with_note("inside a PEM block with a label for something else, or after its first object"));
    }
    whole
}

/// `body` with its escapes and joints removed, so that short parts count
/// together.
fn pem_or_raw(body: &str) -> String {
    if body.len() < 4096 && body.contains(['"', '\'', '\\']) {
        pem_body(body)
    } else {
        body.to_string()
    }
}

const NOT_READ: &str = "contents not read: AegisQ never decodes private key material";

fn private_key(path: &str, line: usize, prefix: &str, header: &str) -> Finding {
    let (mut format, algo) = private_key_format(prefix);
    let mut header = header;
    if header.len() > "-----BEGIN -----".len() + MAX_LABEL {
        format = "label too long to show".into();
        header = "-----BEGIN ... PRIVATE KEY-----";
    }
    let kind = AssetKind::KeyMaterial { kind: KeyMaterialKind::PrivateKey, format };
    // Only the header itself: the rest of the line can hold body text (a
    // one-line PEM, JSON with escaped newlines, a string constant in a
    // binary), so it is never recorded.
    Finding::new(kind, algo, Usage::Unknown, loc(path, line), "pem.private-key").with_evidence(header).with_note(NOT_READ)
}

/// Size of the modulus in a DER `RSAPublicKey` (PKCS#1). `None` if it does
/// not decode, or its modulus is empty, zero or negative. The bits are
/// counted here: `RSAPublicKey::key_size` gives 2040 for a modulus of 2047.
fn rsa_pkcs1_public_bits(der: &[u8]) -> Option<u32> {
    let (_, rsa) = x509_parser::public_key::RSAPublicKey::from_der(der).ok()?;
    ssh_modulus_bits(rsa.modulus)
}

const UNDECODED: &str = "the key does not decode: its size is not known";

/// Whether `f` is a public key or certificate from this module whose RSA key
/// did not decode: the label or the algorithm identifier says RSA, and
/// nothing else about the key is known.
pub(crate) fn is_undecoded_rsa_key(f: &Finding) -> bool {
    let key = match &f.asset {
        AssetKind::KeyMaterial { kind: KeyMaterialKind::PublicKey, .. } => f.algorithm.as_ref(),
        AssetKind::Certificate(c) => c.public_key_algorithm.as_ref(),
        _ => None,
    };
    key.is_some_and(|a| a.family == alg::Family::Rsa && a.parameter_set.is_none())
}

fn with_undecoded_note(f: Finding) -> Finding {
    if is_undecoded_rsa_key(&f) {
        f.with_note(UNDECODED)
    } else {
        f
    }
}

/// The certificates and keys of a DER file.
pub fn scan_der(path: &str, bytes: &[u8], now: OffsetDateTime) -> Vec<Finding> {
    read_der(path, bytes, now).findings
}

/// A DER object at the start of some bytes.
struct DerObject<'a> {
    tag: u8,
    content: &'a [u8],
    /// Its length with tag and length bytes.
    len: usize,
}

/// The object at the start of `b`: a one-byte tag, a definite length, and as
/// many bytes as it says.
fn der_object(b: &[u8]) -> Option<DerObject<'_>> {
    let (&tag, &first) = (b.first()?, b.get(1)?);
    let (head, len) = if first < 0x80 {
        (2, usize::from(first))
    } else {
        let n = usize::from(first & 0x7f);
        if !(1..=4).contains(&n) || tag & 0x1f == 0x1f {
            return None;
        }
        (2 + n, b.get(2..2 + n)?.iter().fold(0usize, |l, &x| (l << 8) | usize::from(x)))
    };
    let end = head.checked_add(len)?;
    Some(DerObject { tag, content: b.get(head..end)?, len: end })
}

/// Whether `bytes` may be a DER file: they start with a sequence. In a
/// short one the length can be a letter (`0x` is 48, 120), so it must fit.
pub(crate) fn starts_as_der(bytes: &[u8]) -> bool {
    matches!(bytes, [0x30, 0x81..=0x84, ..]) || (bytes.first() == Some(&0x30) && der_object(bytes).is_some_and(|o| o.content.len() >= 16))
}

/// Whether a file of `bytes` is DER: one sequence, or a longer one's start.
pub(crate) fn is_der(bytes: &[u8]) -> bool {
    starts_as_der(bytes) && (bytes[1] > 0x80 || der_object(bytes).is_some_and(|o| o.len == bytes.len()))
}

/// Whether `bytes` start as a sequence of indefinite length (BER), with a
/// number, an object identifier or a sequence in it. OpenSSL reads keys and
/// PKCS#7 and PKCS#12 files in this form; AegisQ does not.
pub(crate) fn is_ber(bytes: &[u8]) -> bool {
    matches!(bytes, [0x30, 0x80, 0x02 | 0x06 | 0x30, ..])
}

/// The format and algorithm of a private key in DER, from the tags of its
/// outer structure (RFC 5958, RFC 8017, RFC 5915, OpenSSL's DSA form). No
/// value but the version and an encryption scheme's OID is looked at.
fn der_private_key(object: &DerObject) -> Option<(&'static str, Option<Algorithm>)> {
    const INTEGER: u8 = 0x02;
    const OCTETS: u8 = 0x04;
    const OID: u8 = 0x06;
    const SEQUENCE: u8 = 0x30;
    if object.tag != SEQUENCE {
        return None;
    }
    let (mut tags, mut parts, mut rest) = (Vec::new(), Vec::new(), object.content);
    while !rest.is_empty() && tags.len() < 16 {
        let part = der_object(rest)?;
        rest = &rest[part.len..];
        tags.push(part.tag);
        parts.push(part.content);
    }
    let oid = |i: usize| der_object(parts.get(i)?).filter(|o| o.tag == OID).map(|o| o.content);
    let version = |max: u8| matches!(parts.first(), Some([v]) if *v <= max);
    match tags.as_slice() {
        [INTEGER, SEQUENCE, OCTETS, ..] if version(1) && oid(1).is_some() => Some(("PKCS#8 (DER)", None)),
        // PKCS#5 (1.2.840.113549.1.5) and PKCS#12 (1.2.840.113549.1.12.1).
        [SEQUENCE, OCTETS]
            if oid(0).is_some_and(|o| {
                o.starts_with(b"\x2a\x86\x48\x86\xf7\x0d\x01\x05") || o.starts_with(b"\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x01")
            }) =>
        {
            Some(("PKCS#8 (encrypted, DER)", None))
        }
        [INTEGER, OCTETS, ..] if version(1) && tags[2..].iter().all(|t| matches!(t, 0xa0 | 0xa1)) => {
            Some(("SEC1 EC (DER)", Some(alg::ecdsa(None))))
        }
        t if version(1) && t.len() >= 9 && t[..9].iter().all(|t| *t == INTEGER) => Some(("PKCS#1 RSA (DER)", Some(alg::rsa(None)))),
        t if version(0) && t.len() == 6 && t.iter().all(|t| *t == INTEGER) => Some(("DSA (DER)", Some(alg::dsa(None)))),
        _ => None,
    }
}

/// [`scan_der`], with what was not read: every object of the file, one after
/// the other, is a certificate, a public key or a private key, or counts as
/// not read.
pub(crate) fn read_der(path: &str, bytes: &[u8], now: OffsetDateTime) -> Read {
    let mut read = Read::default();
    let mut rest = bytes;
    // Padding or a line end after the last object is no data.
    while rest.iter().any(|b| !matches!(b, 0 | b'\r' | b'\n' | b' ')) {
        read.blocks += 1;
        let object = der_object(rest).filter(|_| read.findings.len() < MAX_FINDINGS);
        let Some(object) = object else {
            read.unread += 1;
            break;
        };
        let der = &rest[..object.len];
        rest = &rest[object.len..];
        let key = |kind, format: &str, algorithm, detector| {
            let evidence = format!("{format}, {} bytes", der.len());
            let asset = AssetKind::KeyMaterial { kind, format: format.into() };
            Finding::new(asset, algorithm, Usage::Unknown, loc(path, 1), detector).with_evidence(&evidence)
        };
        // First: what may be a private key goes to no parser.
        let (finding, whole) = if let Some((format, algorithm)) = der_private_key(&object) {
            (key(KeyMaterialKind::PrivateKey, format, algorithm, "der.private-key").with_note(NOT_READ), true)
        } else if let Ok((_, cert)) = X509Certificate::from_der(der) {
            certificate_finding(path, 1, &cert, "X.509 (DER)", now)
        } else if let Ok((_, spki)) = SubjectPublicKeyInfo::from_der(der) {
            let k = spki_algorithm(&spki);
            let whole = k.unread.is_none();
            let f = key(KeyMaterialKind::PublicKey, "SPKI (DER)", k.algorithm, "der.public-key");
            (if let Some(why) = k.unread { f.with_note(why) } else { f }, whole)
        } else if let Some(bits) = rsa_pkcs1_public_bits(der) {
            (key(KeyMaterialKind::PublicKey, "PKCS#1 RSA (DER)", Some(alg::rsa(Some(bits))), "der.public-key"), true)
        } else {
            read.unread += 1;
            continue;
        };
        read.findings.push(finding);
        read.unread += usize::from(!whole);
    }
    read.unread_data = read.unread;
    read
}

/// How the type of an OpenSSH certificate ends.
const SSH_CERT: &str = "-cert-v01@openssh.com";

static SSH_PUB: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"(?:^|\s)(?P<type>(?:ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519|sk-ecdsa-sha2-nistp256)-cert-v01@openssh\.com|ssh-rsa|ssh-dss|ssh-ed25519|ssh-ed448|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com|ssh-mldsa-(?:44|65|87)|ssh-mldsa44-ed25519@openssh\.com)\s+(?P<blob>AAAA[0-9A-Za-z+/=]+)").unwrap()
});

/// A word and key data, as in a line for a key of any type: the data starts
/// with the length of the type's name, so with `AAAA`.
static SSH_ANY: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"\S\s+AAAA[0-9A-Za-z+/=]+").unwrap());

/// Reads SSH key data: strings with a length before them (RFC 4251 section 5).
struct SshReader<'a>(&'a [u8]);

impl<'a> SshReader<'a> {
    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let (s, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(s)
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let len = u32::from_be_bytes(self.bytes(4)?.try_into().ok()?);
        self.bytes(usize::try_from(len).ok()?)
    }

    fn strings(&mut self, n: usize) -> Option<Vec<&'a [u8]>> {
        (0..n).map(|_| self.string()).collect()
    }
}

/// The digits of an SSH `mpint`. `None` if it is zero or negative.
fn positive_mpint(b: &[u8]) -> Option<&[u8]> {
    if b.first().is_some_and(|b| b & 0x80 != 0) {
        return None;
    }
    Some(&b[b.iter().position(|b| *b != 0)?..])
}

/// The size of an RSA modulus. `None` if it is zero or negative.
fn ssh_modulus_bits(n: &[u8]) -> Option<u32> {
    let n = positive_mpint(n)?;
    Some((n.len() as u32 - 1) * 8 + (8 - n[0].leading_zeros()))
}

/// A key's type without what OpenSSH adds to it for a certificate or a
/// security key.
fn ssh_base(ty: &str) -> &str {
    let ty = ty.strip_suffix(SSH_CERT).unwrap_or(ty);
    ty.strip_suffix("@openssh.com").unwrap_or(ty)
}

/// The curve and the size of its field in bytes, for an ECDSA type.
fn ssh_curve(base: &str) -> Option<(&str, usize)> {
    let curve = base.strip_prefix("sk-").unwrap_or(base).strip_prefix("ecdsa-sha2-")?;
    Some((curve, [("nistp256", 32), ("nistp384", 48), ("nistp521", 66)].iter().find(|(c, _)| *c == curve)?.1))
}

/// How many fields follow the type of a key. `None` if AegisQ does not know
/// the layout.
fn ssh_field_count(base: &str) -> Option<usize> {
    Some(match base {
        "ssh-ed25519" | "ssh-ed448" | "ssh-mldsa-44" | "ssh-mldsa-65" | "ssh-mldsa-87" => 1,
        // e and n; a curve and a point; a point and an application.
        "ssh-rsa" | "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" | "sk-ssh-ed25519" => 2,
        "sk-ecdsa-sha2-nistp256" => 3,
        "ssh-dss" => 4,
        _ => return None,
    })
}

/// Whether the fields have the form and size that the key's type asks for.
/// Not whether the key is a good one: a point can be off its curve.
fn ssh_fields_fit(base: &str, fields: &[&[u8]]) -> bool {
    match (base, fields) {
        ("ssh-rsa" | "ssh-dss", all) => all.iter().all(|n| positive_mpint(n).is_some()),
        ("ssh-ed25519" | "sk-ssh-ed25519", [key, ..]) => key.len() == 32,
        ("ssh-ed448", [key]) => key.len() == 57,
        ("ssh-mldsa-44", [key]) => key.len() == 1312,
        ("ssh-mldsa-65", [key]) => key.len() == 1952,
        ("ssh-mldsa-87", [key]) => key.len() == 2592,
        // OpenSSH takes uncompressed points only.
        (_, [curve, point, ..]) => {
            ssh_curve(base).is_some_and(|(c, size)| *curve == c.as_bytes() && point.len() == 2 * size + 1 && point[0] == 4)
        }
        _ => false,
    }
}

/// The algorithm that a signature by a key of type `ty` names, and whether
/// the signature has the form and size it asks for. An RSA key's type is
/// `ssh-rsa` whatever it signs with (RFC 8332 section 3), so only the
/// signature tells SHA-1 (also `ssh-rsa`) from SHA-2. `None` if the algorithm
/// is not one for such a key. The signature is not verified.
fn ssh_signature<'a>(ty: &'a str, rsa_bits: Option<u32>, blob: &[u8]) -> Option<(&'a str, bool)> {
    let mut r = SshReader(blob);
    let named = r.string()?;
    let of_key: &[&'a str] = if ty == "ssh-rsa" { &["ssh-rsa", "rsa-sha2-256", "rsa-sha2-512"] } else { &[ty] };
    let name = *of_key.iter().find(|n| n.as_bytes() == named)?;
    let base = ssh_base(ty);
    let fits = |s: &[u8]| match base {
        "ssh-rsa" => !s.is_empty() && rsa_bits.is_none_or(|bits| s.len() <= bits.div_ceil(8) as usize),
        "ssh-dss" => s.len() == 40,
        "ssh-ed25519" | "sk-ssh-ed25519" => s.len() == 64,
        "ssh-ed448" => s.len() == 114,
        "ssh-mldsa-44" => s.len() == 2420,
        "ssh-mldsa-65" => s.len() == 3309,
        "ssh-mldsa-87" => s.len() == 4627,
        _ => ssh_curve(base).is_some_and(|(_, size)| {
            let mut r = SshReader(s);
            let numbers = r.strings(2).unwrap_or_default();
            numbers.len() == 2 && r.0.is_empty() && numbers.iter().all(|n| positive_mpint(n).is_some_and(|n| n.len() <= size))
        }),
    };
    let fits = r.string().is_some_and(fits);
    // A security key adds its flags and counter.
    let end = !base.starts_with("sk-") || r.bytes(1 + 4).is_some();
    Some((name, fits && end && r.0.is_empty()))
}

/// The type of the key of the authority that signed a certificate, if it is
/// one AegisQ knows. No other text of a certificate is kept.
fn ssh_authority_type(name: &[u8]) -> Option<&str> {
    let ty = std::str::from_utf8(name).ok()?;
    let known = ty.len() <= 64
        && ty.bytes().all(|b| b.is_ascii_graphic())
        && !ty.ends_with(SSH_CERT)
        && SSH_PUB.captures(&format!("{ty} AAAAA")).is_some_and(|c| &c["type"] == ty);
    known.then_some(ty)
}

const SSH_DAMAGED: &str = "the key data is damaged, has bytes after its end, or has a layout AegisQ does not know";
const SSH_SIGNATURE_UNREAD: &str =
    "the signature on the certificate was not read: it is malformed, or its algorithm is not one for this key";

/// A finding for a key of type `ty`; `fields` are its fields, if they decode,
/// and `whole` whether nothing is wrong with its data.
fn ssh_key_finding(ty: &str, fields: Option<&[&[u8]]>, whole: bool, at: &Location, detector: &str) -> Finding {
    let of = ty.strip_suffix(SSH_CERT).unwrap_or(ty);
    let size = |i: usize| fields.and_then(|f| ssh_modulus_bits(f.get(i)?));
    let algorithm = match of {
        "ssh-rsa" => Some(alg::rsa(size(1))),
        "ssh-dss" => Some(alg::dsa(size(0))),
        _ => alg::identify(of),
    };
    let f = Finding::new(
        AssetKind::KeyMaterial { kind: KeyMaterialKind::PublicKey, format: format!("OpenSSH {ty}") },
        algorithm,
        Usage::Authentication,
        at.clone(),
        detector,
    )
    .with_evidence(ty);
    let f = with_undecoded_note(f);
    if whole || is_undecoded_rsa_key(&f) {
        f
    } else {
        f.with_note(SSH_DAMAGED)
    }
}

/// The findings for an OpenSSH certificate after the key it certifies: the
/// key of the authority that signed it and, for RSA, the hash of the
/// signature. `r` is at the fields after the certified key, in the order of
/// OpenSSH's PROTOCOL.certkeys. `false` if any of it was not read.
fn ssh_authority(r: &mut SshReader, at: &Location) -> (Vec<Finding>, bool) {
    let parts = (|| {
        r.bytes(8 + 4)?; // serial, kind of certificate
        r.strings(2)?; // key id, principals
        r.bytes(8 + 8)?; // validity
        r.strings(3)?; // critical options, extensions, reserved
        Some((r.string()?, r.string()?))
    })();
    let Some((key, signature)) = parts else { return (vec![], false) };
    let mut k = SshReader(key);
    let Some(ty) = k.string().and_then(ssh_authority_type) else { return (vec![], false) };
    let base = ssh_base(ty);
    let fields = ssh_field_count(base).and_then(|n| k.strings(n));
    let whole = k.0.is_empty() && fields.as_ref().is_some_and(|f| ssh_fields_fit(base, f));
    let mut authority = ssh_key_finding(ty, fields.as_deref(), whole, at, "ssh.certificate-authority-key")
        .with_note("the key of the authority that signed an OpenSSH certificate");
    let rsa_bits = fields.as_ref().and_then(|f| ssh_modulus_bits(f.get(1)?));
    let signed = ssh_signature(ty, rsa_bits, signature);
    let signature_read = signed.is_some_and(|(_, fits)| fits);
    if let Some((name, _)) = signed {
        authority = authority.with_note(format!("signed the certificate with {name}"));
    }
    if !signature_read {
        authority = authority.with_note(SSH_SIGNATURE_UNREAD);
    }
    let mut out = vec![authority];
    if let (Some((name, _)), "ssh-rsa") = (signed, ty) {
        let hash = match name {
            "rsa-sha2-256" => alg::sha2(256),
            "rsa-sha2-512" => alg::sha2(512),
            _ => alg::sha1(),
        };
        let note = format!("the hash of the authority's RSA signature on an OpenSSH certificate: {name} is RSA with {}", hash.name);
        out.push(
            Finding::new(AssetKind::Algorithm, Some(hash), Usage::Authentication, at.clone(), "ssh.certificate-signature")
                .with_evidence(name)
                .with_note(note),
        );
    }
    (out, whole && signature_read && r.0.is_empty())
}

/// The findings for the keys in one line of an SSH key file, and whether all
/// of them were read in full.
fn ssh_line(line: &str, at: &Location) -> (Vec<Finding>, bool) {
    let (mut out, mut read) = (Vec::new(), true);
    // An option can quote a key before the line's own.
    for c in SSH_PUB.captures_iter(line) {
        let ty = &c["type"];
        let certificate = ty.ends_with(SSH_CERT);
        let base = ssh_base(ty);
        let blob = c.name("blob").map_or("", |m| m.as_str());
        let after = c.get(0).and_then(|m| line[m.end()..].chars().next());
        let data = base64::engine::general_purpose::STANDARD.decode(blob).unwrap_or_default();
        let mut r = SshReader(&data);
        let fields = (|| {
            (r.string()? == ty.as_bytes()).then_some(())?;
            if certificate {
                r.string()?; // nonce
            }
            r.strings(ssh_field_count(base)?)
        })();
        let whole = (certificate || r.0.is_empty())
            && after.is_none_or(|c| c.is_whitespace() || c == '"' || c == '\'')
            && fields.as_ref().is_some_and(|f| ssh_fields_fit(base, f));
        let mut key = ssh_key_finding(ty, fields.as_deref(), whole, at, "ssh.public-key");
        read &= whole;
        if certificate {
            let (authority, authority_read) = if fields.is_some() { ssh_authority(&mut r, at) } else { (vec![], false) };
            key = key.with_note("an OpenSSH certificate: the key it certifies");
            if authority.is_empty() {
                key = key.with_note("the key of the authority that signed the certificate was not read");
            }
            read &= authority_read;
            out.push(key);
            out.extend(authority);
        } else {
            out.push(key);
        }
    }
    (out, read)
}

/// Whether a line of `text` looks like an SSH key of any type.
pub(crate) fn has_ssh_key(text: &str) -> bool {
    SSH_ANY.is_match(text)
}

/// Scan `authorized_keys`, `known_hosts` and `*.pub` files. A certificate
/// gives a finding for the key it certifies, one for its authority's key and,
/// if that is an RSA key, one for the hash of its signature.
pub fn scan_ssh_public_keys(path: &str, text: &str) -> Vec<Finding> {
    read_ssh_public_keys(path, text).0
}

/// As [`scan_ssh_public_keys`], with the number of lines for an SSH key that
/// were not read, or not in full: a key, a certificate or its signature is
/// damaged or has bytes after its end, a type or a signature's algorithm is
/// not one AegisQ knows, or an RSA type is named and the key data is missing.
/// After [`MAX_FINDINGS`] findings no line is read any more; each one for a
/// key counts as not read.
pub(crate) fn read_ssh_public_keys(path: &str, text: &str) -> (Vec<Finding>, usize) {
    let rsa = |w: &str| w.strip_suffix(SSH_CERT).unwrap_or(w) == "ssh-rsa";
    let (mut out, mut unread) = (Vec::new(), 0);
    for (i, line) in text.lines().enumerate() {
        if line.trim_start().starts_with('#') {
            continue;
        }
        if out.len() >= MAX_FINDINGS {
            unread += usize::from(SSH_ANY.is_match(line));
            continue;
        }
        let (found, read) = ssh_line(line, &loc(path, i + 1));
        let missed = found.is_empty() && (SSH_ANY.is_match(line) || line.split_whitespace().any(rsa));
        unread += usize::from(!read || missed);
        out.extend(found);
    }
    (out, unread)
}

#[cfg(test)]
mod tests {

    /// Many empty PEM blocks used to cost a line count from the start of the
    /// text each (quadratic; code review of 2026-12-14, AQ-16): 2 MiB took
    /// 11 s. Counting on from the previous block keeps it linear.
    #[test]
    fn aq_16_many_pem_blocks_are_counted_in_linear_time() {
        let block = "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n";
        let text = block.repeat(2 * 1024 * 1024 / block.len());
        let started = std::time::Instant::now();
        assert!(scan_pem_text("many.pem", &text, OffsetDateTime::UNIX_EPOCH).is_empty());
        let took = started.elapsed();
        assert!(took < std::time::Duration::from_secs(2), "{took:?}");
    }

    /// The line of each block is the one the old count from the start gave,
    /// with CRLF line ends and a header in the middle of a line included.
    #[test]
    fn aq_16_block_lines_are_unchanged() {
        let pem = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/simulated-bank/pki/root-ca.pem")).unwrap();
        let text = format!("a\r\nb\n{pem}\nx = {pem}\r\n\r\n{pem}");
        let begin = "-----BEGIN CERTIFICATE-----";
        let mut want = Vec::new();
        let mut from = 0;
        while let Some(at) = text[from..].find(begin).map(|s| s + from) {
            want.push(text[..at].lines().count() + 1);
            from = at + begin.len();
        }
        let got: Vec<usize> = scan_pem_text("t", &text, OffsetDateTime::UNIX_EPOCH).iter().filter_map(|f| f.location.line).collect();
        assert_eq!(want.len(), 3);
        assert_eq!(got, want);
    }

    use super::*;

    // Throwaway self-signed RSA-1024 certificates; the keys were not kept.
    // openssl req -x509 -newkey rsa:1024 -sigopt rsa_padding_mode:pss -sha1
    const PSS_SHA1: &str = concat!(
        "MIICHjCCAYegAwIBAgIUbnTIu67BZUWq1xkQtw1kGbkGYJkwDQYJKoZIhvcNAQEKMAAwIDEeMBwGA1UEAwwVcHNzLXNoYTEuZXhh",
        "bXBsZS50ZXN0MCAXDTI2MTIyNDA0MzAxOFoYDzIxMjYxMTMwMDQzMDE4WjAgMR4wHAYDVQQDDBVwc3Mtc2hhMS5leGFtcGxlLnRl",
        "c3QwgZ8wDQYJKoZIhvcNAQEBBQADgY0AMIGJAoGBANYUQLmwGbZ9syWL6gR1bH5aCJa4FzeKk4/tmvo+YzBJrZthFKrTGkrRKt7w",
        "En/xp5JwA+/FICVH6CcLuP3lFKaLzhSKy3YqJZwmvhcuWRVJwhz50VfPfV1XgYmeZIJadkTpX61Rj7nnxwQA9BG401ln232pnMaC",
        "ANPEpAsptPanAgMBAAGjUzBRMB0GA1UdDgQWBBTXiiMJU/SJ58lPT46zLJ0uMSarZTAfBgNVHSMEGDAWgBTXiiMJU/SJ58lPT46z",
        "LJ0uMSarZTAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCjAAA4GBALEY/DkbwGcpuSqgoaaYSphU6k8CtLdOnBD695TveUUR",
        "Rcxx9JxHbyeXh9TVY6x2TxEaaFWHsv+cAMgY6LfYFchWAlNQFm8uV/tB6Ry0LZY5MJ49eKqk5DbDnBiONl79Sr+kj2JAoK5I/VYN",
        "wyBsppY43lrROhdjumyMCvNTbKrz",
    );
    // The same with -sha256.
    const PSS_SHA256: &str = concat!(
        "MIICgDCCAbqgAwIBAgIUZAeAKg106yJ7v+Nm5VfLOYsp6XowPAYJKoZIhvcNAQEKMC+gDzANBglghkgBZQMEAgEFAKEcMBoGCSqG",
        "SIb3DQEBCDANBglghkgBZQMEAgEFADAiMSAwHgYDVQQDDBdwc3Mtc2hhMjU2LmV4YW1wbGUudGVzdDAgFw0yNjEyMjQwNDMwMTha",
        "GA8yMTI2MTEzMDA0MzAxOFowIjEgMB4GA1UEAwwXcHNzLXNoYTI1Ni5leGFtcGxlLnRlc3QwgZ8wDQYJKoZIhvcNAQEBBQADgY0A",
        "MIGJAoGBAL+sNd5kynULQXG96GsrE7kMOkqlJzUGzibcoFf7FU1RcW5qFN5N2GB2mZf2hSsiDqS9ueM1cPxEYpFMoa0nCgJR6BpR",
        "MdOxCahrAr4S+cLIK0GvWXBwleNn1mSjwL4VATc6JT0ByntjPy4k/kKS9O3pK2Iy+TZwKTV5QwmmaX89AgMBAAGjUzBRMB0GA1Ud",
        "DgQWBBS+fX6vEWGQFTqMTs/QrAaKEkAGjzAfBgNVHSMEGDAWgBS+fX6vEWGQFTqMTs/QrAaKEkAGjzAPBgNVHRMBAf8EBTADAQH/",
        "MDwGCSqGSIb3DQEBCjAvoA8wDQYJYIZIAWUDBAIBBQChHDAaBgkqhkiG9w0BAQgwDQYJYIZIAWUDBAIBBQADgYEAB851H5p2ESiz",
        "svUm6KjHx6yyRSA/JtztySh21dm2Z6wsycyHZfMN20dYB9oKS8v3rRct+IVWERxODSz7Wz88vzL4Jt8v6HaBHVVeLN+PWzbF2Rug",
        "2lDfsAGPEw2Yo4UTn/2HatkysqUv3lj/enigt5SbcQ2khD5EvTCEaYEIgiI=",
    );
    // sha1WithRSAEncryption
    const PKCS1_SHA1: &str = concat!(
        "MIICFDCCAX2gAwIBAgIUYmJi1dO7gdNWO9xJWGfzlXQZaccwDQYJKoZIhvcNAQEFBQAwGzEZMBcGA1UEAwwQdjE1LmV4YW1wbGUu",
        "dGVzdDAgFw0yNjEyMjQwNDMwMThaGA8yMTI2MTEzMDA0MzAxOFowGzEZMBcGA1UEAwwQdjE1LmV4YW1wbGUudGVzdDCBnzANBgkq",
        "hkiG9w0BAQEFAAOBjQAwgYkCgYEAv55fMwM9lC8IJ4Uh2quKmySV5+qRs5yTfEOycmaXjzzifsZ1SaQcOh752Urv/3FwBDFjnS6g",
        "UcRSbz4qDIQu2t82MdjndC1UsAu0qA4aSbZ0+DV9dsyjwKtujo5Y9qh1GRh4mmdOY+hh535/aaKtNtd5DuIp1YqxxIrqX6uL45MC",
        "AwEAAaNTMFEwHQYDVR0OBBYEFFc3ZB1p/ApL3Pdg9NUxDI6Xy3D7MB8GA1UdIwQYMBaAFFc3ZB1p/ApL3Pdg9NUxDI6Xy3D7MA8G",
        "A1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQEFBQADgYEASX7gpAo3sXpTauT/raLLHm8fuOIZlqc6H67TnnP/R1F3S8kFR9Xu9J5N",
        "AWCvWRsoWpzM8nXPe28Fnx1mX5nPDLa8mdqjHzj1WoQS2ulqs9oC6TB7fcY7NCyPMXapXqSpKcUmUHVCfmZarljZbk0n4ZH030e6",
        "rArJ9adWToWevx4=",
    );

    /// The certificate `der`, its bytes changed by `edit`, as (name of the
    /// signature algorithm, its status, notes).
    fn signature_of(cert: &str, edit: impl Fn(&mut Vec<u8>)) -> (String, aegisq_core::QuantumStatus, Vec<String>) {
        use base64::engine::general_purpose::STANDARD;
        let mut der = STANDARD.decode(cert).unwrap();
        edit(&mut der);
        let pem = format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", STANDARD.encode(der));
        let f = scan_pem_text("c.pem", &pem, OffsetDateTime::UNIX_EPOCH).remove(0);
        let AssetKind::Certificate(c) = f.asset else { panic!("no certificate") };
        let a = c.signature_algorithm.unwrap();
        (a.name, a.status, f.notes)
    }

    fn replace_all(der: &mut [u8], from: &[u8], to: &[u8]) {
        let mut hits = 0;
        for i in 0..=der.len() - from.len() {
            if der[i..].starts_with(from) {
                der[i..i + to.len()].copy_from_slice(to);
                hits += 1;
            }
        }
        assert!(hits > 0);
    }

    /// U1-F3: the digest of an RSASSA-PSS signature is in its parameters.
    #[test]
    fn the_digest_inside_pss_parameters_is_read() {
        use aegisq_core::QuantumStatus::{ClassicallyBroken, QuantumVulnerable};
        assert_eq!(signature_of(PSS_SHA1, |_| ()), ("RSA-with-SHA-1".into(), ClassicallyBroken, vec![]));
        assert_eq!(signature_of(PSS_SHA256, |_| ()), ("RSA".into(), QuantumVulnerable, vec![]));
        // id-sha256 changed to an OID nobody assigned.
        let sha256 = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
        let (_, _, notes) =
            signature_of(PSS_SHA256, |der| replace_all(der, &sha256, &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x7f]));
        assert!(notes[0].contains("not known: OID 2.16.840.1.101.3.4.2.127"), "{notes:?}");
        // Parameters that are not a SEQUENCE: here an empty NULL.
        let pss = [0x01, 0x01, 0x0a, 0x30, 0x00];
        let (_, _, notes) = signature_of(PSS_SHA1, |der| replace_all(der, &pss, &[0x01, 0x01, 0x0a, 0x05, 0x00]));
        assert!(notes[0].contains("could not be read"), "{notes:?}");
    }

    /// U1-F3: md2WithRSAEncryption (.2) and md4WithRSAEncryption (.3) in
    /// place of sha1WithRSAEncryption (.5).
    #[test]
    fn md2_and_md4_signatures_are_broken() {
        use aegisq_core::QuantumStatus::ClassicallyBroken;
        let oid = |last| [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, last];
        for (last, name) in [(2, "RSA-with-MD2"), (3, "RSA-with-MD4"), (5, "RSA-with-SHA-1")] {
            let (got, status, _) = signature_of(PKCS1_SHA1, |der| replace_all(der, &oid(5), &oid(last)));
            assert_eq!((got.as_str(), status), (name, ClassicallyBroken));
        }
    }

    #[test]
    fn private_key_header_only() {
        let text = "-----BEGIN RSA PRIVATE KEY-----\nnot-a-real-key\n-----END RSA PRIVATE KEY-----\n";
        let f = scan_pem_text("k.pem", text, OffsetDateTime::now_utc());
        assert_eq!(f.len(), 1);
        assert!(matches!(f[0].asset, AssetKind::KeyMaterial { kind: KeyMaterialKind::PrivateKey, .. }));
        assert!(!f[0].evidence.contains("not-a-real-key"));
        let f = scan_pem_text("k", "-----BEGIN OPENSSH PRIVATE KEY-----", OffsetDateTime::now_utc());
        assert_eq!(f[0].name(), "private key (OpenSSH)");
    }

    /// Regression for the jar and oci fuzz findings at the v0.9 close: text
    /// that shares the header's line (body fragments of a one-line PEM, JSON
    /// with escaped newlines, a string constant) must not reach the evidence.
    /// The bodies here are TEST ONLY filler, not key material.
    #[test]
    fn private_key_evidence_is_the_header_and_nothing_else_on_its_line() {
        let now = OffsetDateTime::now_utc();
        for (text, header) in [
            ("-----BEGIN PRIVATE KEY----- TESTONLYshort -----END PRIVATE KEY-----", "-----BEGIN PRIVATE KEY-----"),
            (
                r#"{"private_key": "-----BEGIN RSA PRIVATE KEY-----\nTESTONLYshort\n-----END RSA PRIVATE KEY-----\n"}"#,
                "-----BEGIN RSA PRIVATE KEY-----",
            ),
            ("\": \"layers\"-----BEGIN EC PRIVATE KEY-----TESTONLYshort", "-----BEGIN EC PRIVATE KEY-----"),
        ] {
            let f = scan_pem_text("k", text, now);
            assert_eq!(f.len(), 1, "{text}");
            assert_eq!(f[0].evidence, header, "{text}");
        }
    }

    /// Regression for a jar fuzz finding (campaign run 1): a label longer than
    /// the evidence limit cut the header off before its closing dashes. The
    /// key is still reported, without the label.
    #[test]
    fn a_private_key_label_too_long_for_the_evidence_is_left_out() {
        let now = OffsetDateTime::now_utc();
        let fits = format!("-----BEGIN {} PRIVATE KEY-----", "A".repeat(MAX_LABEL - " PRIVATE KEY".len()));
        let f = scan_pem_text("k", &fits, now);
        assert_eq!(f[0].evidence, fits);
        for n in [MAX_LABEL - " PRIVATE KEY".len() + 1, 200, 100_000] {
            let f = scan_pem_text("k", &format!("-----BEGIN {} PRIVATE KEY-----", "A".repeat(n)), now);
            assert_eq!(f.len(), 1, "{n}");
            assert_eq!(f[0].evidence, "-----BEGIN ... PRIVATE KEY-----", "{n}");
            assert_eq!(f[0].name(), "private key (label too long to show)", "{n}");
            assert_eq!(f[0].detector, "pem.private-key");
        }
    }

    /// V11-5: the size of a DSA key is in its parameters, or in the first
    /// field of an SSH key.
    #[test]
    fn the_size_of_a_dsa_key_is_read() {
        fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
            let len = content.len() as u16;
            [&[tag, 0x82], &len.to_be_bytes()[..], content].concat()
        }
        // A prime of 1024 bits has a zero byte before it, so that it is not negative.
        let p = [&[0u8, 0x80][..], &[1; 127]].concat();
        let oid: &[u8] = &[0x06, 7, 0x2a, 0x86, 0x48, 0xce, 0x38, 4, 1];
        let parameters = tlv(0x30, &[tlv(2, &p), tlv(2, &[1; 20]), tlv(2, &[2; 128])].concat());
        let key = |parameters: &[u8]| {
            let point = [&[0][..], &tlv(2, &[3; 128])].concat();
            tlv(0x30, &[tlv(0x30, &[oid, parameters].concat()), tlv(3, &point)].concat())
        };
        for (parameters, name, unread) in
            [(&parameters[..], "DSA-1024", 0), (&[], "DSA", 1), (&[5, 0], "DSA", 1), (&tlv(0x30, &tlv(2, &[0x80; 8])), "DSA", 1)]
        {
            let read = read_der("k.der", &key(parameters), OffsetDateTime::UNIX_EPOCH);
            assert_eq!(read.findings.len(), 1);
            assert_eq!(read.findings[0].algorithm.as_ref().unwrap().name, name);
            assert_eq!(read.unread, unread, "{name}");
        }
        let field = |b: &[u8]| [&(b.len() as u32).to_be_bytes()[..], b].concat();
        let blob = [field(b"ssh-dss"), field(&p), field(&[1; 20]), field(&[2; 128]), field(&[3; 128])].concat();
        let line = format!("ssh-dss {}", base64::engine::general_purpose::STANDARD.encode(blob));
        assert_eq!(scan_ssh_public_keys("id_dsa.pub", &line)[0].algorithm.as_ref().unwrap().name, "DSA-1024");
    }

    #[test]
    fn ssh_rsa_bits_from_blob() {
        // ssh-rsa blob: string "ssh-rsa", mpint e=65537, mpint n with top bit set at 2048 bits.
        let mut blob = Vec::new();
        let mut put = |b: &[u8]| {
            blob.extend_from_slice(&(b.len() as u32).to_be_bytes());
            blob.extend_from_slice(b);
        };
        put(b"ssh-rsa");
        put(&[0x01, 0x00, 0x01]);
        let mut n = vec![0u8];
        n.push(0xC3);
        n.extend(std::iter::repeat_n(0xAB, 255));
        put(&n);
        let b64 = base64::engine::general_purpose::STANDARD.encode(&blob);
        assert_eq!(ssh_modulus_bits(&n), Some(2048));
        let f = scan_ssh_public_keys("authorized_keys", &format!("ssh-rsa {b64} ops@bank\n"));
        assert_eq!(f[0].algorithm.as_ref().unwrap().name, "RSA-2048");
    }

    #[test]
    fn ssh_ed25519() {
        let f = scan_ssh_public_keys("id.pub", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample a@b\n");
        assert_eq!(f[0].algorithm.as_ref().unwrap().name, "Ed25519");
    }

    // ---- AI review of 2026-12-23, unit U1 ----

    fn now() -> OffsetDateTime {
        OffsetDateTime::UNIX_EPOCH
    }

    fn certificate(name: &str) -> String {
        std::fs::read_to_string(format!("{}/../../examples/simulated-bank/pki/{name}.pem", env!("CARGO_MANIFEST_DIR"))).unwrap()
    }

    fn to_der(pem: &str) -> Vec<u8> {
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        base64::engine::general_purpose::STANDARD.decode(body).unwrap()
    }

    fn to_pem(label: &str, der: &[u8]) -> String {
        let body = base64::engine::general_purpose::STANDARD.encode(der);
        let lines: Vec<&str> = body.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect();
        format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
    }

    /// A DER object of `tag` around the parts.
    fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
        let content = parts.concat();
        let len = u16::try_from(content.len()).unwrap().to_be_bytes();
        let mut out = vec![tag];
        match content.len() {
            n if n < 0x80 => out.push(len[1]),
            _ => out.extend([0x82, len[0], len[1]]),
        }
        out.extend(content);
        out
    }

    /// Key structures with filler where a key would be.
    fn fake_private_keys() -> Vec<(&'static str, Vec<u8>)> {
        let filler = [0x55u8; 48];
        let int = |n: usize| der(2, &[&filler[..n]]);
        let ed25519 = der(6, &[&[0x2b, 0x65, 0x70]]);
        let pbes2 = der(6, &[&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d]]);
        let (v0, v1) = (der(2, &[&[0]]), der(2, &[&[1]]));
        let rsa: Vec<u8> = (0..8).flat_map(|_| int(24)).collect();
        let dsa: Vec<u8> = (0..5).flat_map(|_| int(24)).collect();
        vec![
            ("PKCS#8 (DER)", der(0x30, &[&v0, &der(0x30, &[&ed25519]), &der(4, &[&filler[..34]])])),
            ("PKCS#8 (encrypted, DER)", der(0x30, &[&der(0x30, &[&pbes2]), &der(4, &[&filler])])),
            ("PKCS#1 RSA (DER)", der(0x30, &[&v0, &rsa])),
            ("DSA (DER)", der(0x30, &[&v0, &dsa])),
            ("SEC1 EC (DER)", der(0x30, &[&v1, &der(4, &[&filler[..32]]), &der(0xa0, &[&der(6, &[&[0x2a, 3, 4]])])])),
        ]
    }

    fn rsa_public(modulus: &[u8]) -> Vec<u8> {
        der(0x30, &[&der(2, &[modulus]), &der(2, &[&[1, 0, 1]])])
    }

    fn spki(oid: &[u8], parameters: &[u8], key: &[u8]) -> Vec<u8> {
        der(0x30, &[&der(0x30, &[&der(6, &[oid]), parameters]), &der(3, &[&[0], key])])
    }

    const RSA_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1];
    const EC_OID: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1];

    /// Scan one file through the entry point; the findings and whether the
    /// scan was complete.
    fn scan(name: &str, bytes: &[u8]) -> (Vec<Finding>, crate::ScanStats) {
        let mut stats = crate::ScanStats::default();
        (crate::scan_bytes(name, bytes, now(), &mut stats), stats)
    }

    fn private(f: &[Finding]) -> usize {
        f.iter().filter(|f| matches!(f.asset, AssetKind::KeyMaterial { kind: KeyMaterialKind::PrivateKey, .. })).count()
    }

    #[test]
    fn u1_f2_a_nul_byte_does_not_hide_a_pem_block() {
        let key = "-----BEGIN PRIVATE KEY-----\nTESTONLYnotakey\n-----END PRIVATE KEY-----\n";
        for name in ["k.pem", "k", "k.key", "notes.txt", "k.py"] {
            for text in [format!("{key}\0"), format!("\0{key}"), key.replace("TEST", "TE\0ST")] {
                let (f, _) = scan(name, text.as_bytes());
                assert_eq!(private(&f), 1, "{name}");
            }
        }
        let cert = certificate("legacy-partner");
        let (f, stats) = scan("c.pem", format!("{cert}\0").as_bytes());
        assert_eq!((f.len(), stats.skipped_unreadable), (1, 0));
        // UTF-16 without a byte-order mark.
        let wide: Vec<u8> = key.encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(private(&scan("k.txt", &wide).0), 1);
        // A block that does not decode is counted, and a program that only
        // holds the word is a binary file as before.
        let (f, stats) = scan("c.bin", b"\0-----BEGIN CERTIFICATE-----\nTUlJQ1RFU1RPTkxZbm90YWNlcnQ=\n-----END CERTIFICATE-----\n");
        assert_eq!((f.len(), stats.skipped_unreadable), (0, 1));
        let (f, stats) = scan("prog.bin", b"\0usage: starts with -----BEGIN %s-----\0");
        assert_eq!((f.len(), stats.skipped_unreadable, stats.skipped_binary), (0, 0, 1));
    }

    #[test]
    fn u1_f4_a_mentioned_header_hides_nothing_and_every_cut_block_counts() {
        let cert = certificate("legacy-partner");
        let mention = "The file starts with -----BEGIN CERTIFICATE----- and a body.\n\n";
        let (f, stats) = scan("README.txt", format!("{mention}{cert}").as_bytes());
        assert_eq!((f.len(), stats.skipped_unreadable), (1, 0));
        // Cut before its END line, with a good one after it.
        let cut: String = cert.lines().take(5).map(|l| format!("{l}\n")).collect();
        let (f, stats) = scan("README.txt", format!("text\n{cut}{cert}").as_bytes());
        assert_eq!((f.len(), stats.skipped_unreadable), (1, 1));
        // A damaged one.
        let (f, stats) = scan("README.txt", format!("text\n{}", cert.replace("MII", "MIJ")).as_bytes());
        assert_eq!((f.len(), stats.skipped_unreadable), (0, 1));
        // Words and dots are no data.
        for quote in ["-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----", "-----BEGIN .* PRIVATE KEY-----", mention] {
            let (f, stats) = scan("README.txt", format!("text\n{quote}").as_bytes());
            assert_eq!((f.len(), stats.skipped_unreadable), (0, 0), "{quote}");
        }
    }

    #[test]
    fn u1_f6_every_private_key_on_a_line_is_reported() {
        let line = r#"{"a":"-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----","b":"-----BEGIN RSA PRIVATE KEY-----\ny"}"#;
        let f = scan_pem_text("k.json", line, now());
        let names: Vec<String> = f.iter().map(Finding::name).collect();
        assert_eq!(names, ["private key (PKCS#8)", "private key (PKCS#1 RSA)"]);
        assert!(f.iter().all(|f| f.location.line == Some(1)));
    }

    #[test]
    fn u1_f7_other_forms_of_pem_are_read_or_counted() {
        let cert = certificate("legacy-partner");
        let escaped = cert.trim_end().replace('\n', "\\n");
        let literals = format!("PEM = (\"{}\")", cert.trim_end().replace('\n', "\\n\"\n  \""));
        let plus = format!("var c = \"{}\";", cert.trim_end().replace('\n', "\\n\" +\n  \""));
        for text in [
            format!("{{\"cert\":\"{escaped}\"}}"),
            format!("{{\"cert\":\"{}\"}}", escaped.replace('/', "\\/")),
            literals,
            plus,
            cert.lines().map(|l| format!("# {l}\n")).collect(),
            format!("text\n{}", cert.replace(" CERTIFICATE", " TRUSTED CERTIFICATE")),
            format!("text\n{}", cert.replace(" CERTIFICATE", " X509 CERTIFICATE")),
            format!("\u{feff}{cert}"),
        ] {
            let (f, stats) = scan("c.txt", text.as_bytes());
            assert_eq!((f.len(), stats.skipped_unreadable), (1, 0), "{text}");
            assert_eq!(f[0].algorithm.as_ref().unwrap().name, "RSA-1024");
        }
        for (label, name) in [
            ("ML-DSA-44 PRIVATE KEY", "private key (ML-DSA-44)"),
            ("PGP PRIVATE KEY BLOCK", "private key (OpenPGP)"),
            ("Any PRIVATE KEY", "private key (Any)"),
        ] {
            let (f, _) = scan("k.txt", format!("text\n-----BEGIN {label}-----\nx").as_bytes());
            assert_eq!(f[0].name(), name);
            assert_eq!(f[0].evidence, format!("-----BEGIN {label}-----"));
        }
        for label in ["CERTIFICATE REQUEST", "X509 CRL", "PGP PUBLIC KEY BLOCK", "PKCS7"] {
            for before in ["", "text\n", "\u{feff}"] {
                let text = format!("{before}-----BEGIN {label}-----\nTUlJQ1RFU1RPTkxZbm90YWNlcnQ=\n-----END {label}-----\n");
                let (f, stats) = scan("c.txt", text.as_bytes());
                assert_eq!((f.len(), stats.skipped_unreadable), (0, 1), "{label} {before:?}");
            }
        }
        for (text, name) in [
            ("PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nPrivate-Lines: 1\nTESTONLY\n", "private key (PuTTY)"),
            ("---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\nTESTONLY\n", "private key (ssh.com)"),
        ] {
            let (f, _) = scan("k.ppk", text.as_bytes());
            assert_eq!((f.len(), f[0].name().as_str()), (1, name));
            assert!(!format!("{f:?}").contains("TESTONLY"));
        }
    }

    #[test]
    fn u1_f8_der_is_recognised_under_any_name() {
        for (format, key) in fake_private_keys() {
            for name in ["server.key", "k.p8", "k", "k.pem", "k.der", "k.crt"] {
                let (f, stats) = scan(name, &key);
                assert_eq!((private(&f), stats.skipped_unreadable), (1, 0), "{name} {format}");
                assert_eq!(f[0].name(), format!("private key ({format})"));
                assert_eq!(f[0].evidence, format!("{format}, {} bytes", key.len()));
                assert_eq!(f[0].detector, "der.private-key");
            }
        }
        let cert = to_der(&certificate("legacy-partner"));
        for name in ["c.pem", "c.ca", "c", "c.der"] {
            let (f, stats) = scan(name, &cert);
            assert_eq!((f.len(), stats.skipped_unreadable), (1, 0), "{name}");
            assert_eq!(f[0].algorithm.as_ref().unwrap().name, "RSA-1024");
        }
        let (f, _) = scan("c.pub", &spki(&[0x2b, 0x65, 0x70], &[], &[7; 32]));
        assert_eq!((f.len(), f[0].name().as_str()), (1, "public key (SPKI (DER))"));
        // A sequence that is none of these, and key files that are not DER.
        let other = der(0x30, &[&der(6, &[&[0x2a, 3, 4]]), &der(0xa0, &[&[0; 40]])]);
        for (name, bytes) in [("c.p7b", &other), ("c", &other), ("k.key", &vec![0u8; 64])] {
            let (f, stats) = scan(name, bytes);
            assert_eq!((f.len(), stats.skipped_unreadable), (0, 1), "{name}");
        }
        let (_, stats) = scan("image.raw", &[0u8; 64]);
        assert_eq!((stats.skipped_binary, stats.skipped_unreadable), (1, 0));
    }

    #[test]
    fn u1_f9_what_follows_the_first_object_is_read_or_counted() {
        let (good, weak) = (to_der(&certificate("root-ca")), to_der(&certificate("legacy-partner")));
        let key = &fake_private_keys()[0].1;
        let (f, stats) = scan("c.crt", &[&good[..], &weak, key].concat());
        assert_eq!((f.len(), private(&f), stats.skipped_unreadable), (3, 1, 0));
        let (f, stats) = scan("c.crt", &[&good[..], b"rest"].concat());
        assert_eq!((f.len(), stats.skipped_unreadable), (1, 1));
        // A line end or padding is no data.
        let (f, stats) = scan("c.crt", &[&good[..], b"\r\n\0\0"].concat());
        assert_eq!((f.len(), stats.skipped_unreadable), (1, 0));
        // In a PEM block, and a private key under a public label.
        let (f, stats) = scan("c.pem", to_pem("CERTIFICATE", &[&good[..], key].concat()).as_bytes());
        assert_eq!((f.len(), private(&f), stats.skipped_unreadable), (2, 1, 0));
        for label in ["CERTIFICATE", "PUBLIC KEY", "RSA PUBLIC KEY"] {
            let (f, stats) = scan("c.pem", to_pem(label, key).as_bytes());
            assert_eq!((f.len(), private(&f), stats.skipped_unreadable), (1, 1, 0), "{label}");
        }
    }

    #[test]
    fn u1_f10_an_unknown_key_type_or_curve_is_named_and_counted() {
        let unknown = der(6, &[&[0x2b, 0x24, 3, 3, 2, 8, 1, 1, 99]]);
        for (key, note) in [
            (spki(&[0x2a, 3, 4, 5], &[], &[7; 32]), "OID 1.2.3.4.5"),
            (spki(EC_OID, &unknown, &[4; 65]), "OID 1.3.36.3.3.2.8.1.1.99"),
            (spki(EC_OID, &der(0x30, &[&[2, 1, 1]]), &[4; 65]), "explicit parameters"),
        ] {
            for (name, bytes) in [("k.pem", to_pem("PUBLIC KEY", &key).into_bytes()), ("k.der", key.clone())] {
                let (f, stats) = scan(name, &bytes);
                assert_eq!((f.len(), stats.skipped_unreadable), (1, 1), "{name} {note}");
                assert!(f[0].notes.iter().any(|n| n.contains(note)), "{:?}", f[0].notes);
            }
        }
        // A certificate for such a key: the RSA key's OID with another end.
        let mut cert = to_der(&certificate("root-ca"));
        let at = cert.windows(RSA_OID.len()).position(|w| w == RSA_OID).unwrap();
        cert[at + RSA_OID.len() - 1] = 0x7f;
        let (f, stats) = scan("c.der", &cert);
        assert_eq!((f.len(), stats.skipped_unreadable), (1, 1));
        let notes = f[0].notes.join("; ");
        assert!(notes.contains("OID 1.2.840.113549.1.1.127") && notes.contains("not of its key"), "{notes}");
    }

    #[test]
    fn the_size_of_an_elliptic_curve_key_is_the_size_of_its_field() {
        for (oid, name, bits) in [
            (&[0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 1][..], "P-192", 192),
            (&[0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7], "P-256", 256),
            (&[0x2b, 0x81, 4, 0, 0x23], "P-521", 521),
            (&[0x2b, 0x81, 4, 0, 0x10], "sect283k1", 283),
            (&[0x2b, 0x24, 3, 3, 2, 8, 1, 1, 9], "brainpoolP320r1", 320),
        ] {
            let key = spki(EC_OID, &der(6, &[oid]), &[4; 65]);
            let (_, spki) = SubjectPublicKeyInfo::from_der(&key).unwrap();
            let read = spki_algorithm(&spki);
            assert_eq!((read.bits, read.unread.as_deref()), (Some(bits), None), "{name}");
            assert!(read.algorithm.unwrap().curve.unwrap().contains(name), "{name}");
        }
    }

    #[test]
    fn u1_f11_no_free_text_reaches_a_key_type() {
        let line = "ssh-mldsa\u{1b}[2Jhello-TESTONLY0123456789abcdefghij AAAAB3NzTESTONLY\n";
        let (f, stats) = scan("authorized_keys", line.as_bytes());
        assert_eq!((f.len(), stats.skipped_unreadable), (0, 1));
        let label = "4d1f9ac07be25d8836b1c4e97a02f35d4d1f9ac0";
        let (f, _) = scan("k.txt", format!("-----BEGIN {label} PRIVATE KEY-----").as_bytes());
        assert_eq!(f.len(), 1);
        assert!(!format!("{f:?}").contains(&label[..8]), "{f:?}");
    }

    /// U1b-9: a key file in which nothing was found was counted only if it
    /// holds a NUL byte.
    #[test]
    fn a_key_file_that_nothing_could_read_is_counted() {
        use base64::engine::general_purpose::STANDARD;
        let raw: Vec<u8> = (1..=32).map(|i| i * 7).collect();
        let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        let base64 = STANDARD.encode(&raw);
        let certificate = STANDARD.encode(to_der(&certificate("root-ca")));
        let exts = "pem der cer crt cert ca csr crl key priv pub p7b p7c p8 pk8 p12 pfx ppk";
        for ext in exts.split(' ') {
            for content in [
                &raw[..],
                hex.as_bytes(),
                base64.as_bytes(),
                certificate.as_bytes(),
                b"untrusted comment: key\nRWRTY0IyAAAAAAAAAAAAAAAAAA\n",
            ] {
                let (f, stats) = scan(&format!("server.{ext}"), content);
                assert_eq!((f.len(), stats.skipped_unreadable, stats.not_recognised), (0, 1, 0), "{ext} {content:?}");
            }
            let (_, stats) = scan(&format!("empty.{ext}"), b" \n");
            assert_eq!(stats.skipped_unreadable, usize::from(matches!(ext, "der" | "cer" | "crt" | "cert")), "{ext}");
        }
        assert_eq!(scan("k.key", b"words").1.skipped_unreadable, 1);
        // Read, or not the name of a key file.
        for (name, content) in [("k.key", "-----BEGIN PRIVATE KEY-----\n"), ("k.txt", base64.as_str()), ("k.pub", "# words\n")] {
            assert_eq!(scan(name, content.as_bytes()).1.skipped_unreadable, 0, "{name}");
        }
        // BER, under any name.
        let ber = [&[0x30, 0x80, 2, 1, 0, 0x30, 0x80, 6, 3, 0x2b, 0x65, 0x70, 0, 0, 4, 34, 4, 32][..], &raw, &[0, 0]].concat();
        assert_eq!(scan("k", &ber).1.skipped_unreadable, 1);
    }

    /// U1b-11: headers in other spellings gave nothing, not even a count.
    #[test]
    fn a_header_in_another_spelling_is_found_or_counted() {
        let body = "TUlJQ1RFU1RPTkxZbm90YWtleW5vdGFrZXlub3Rha2V5";
        for (name, text, format) in [
            ("uml.txt", format!("text\n-----BEGIN M\u{dc} PRIVATE KEY-----\n{body}\n"), "(label not shown)"),
            ("k.py", format!("K = (\"-----BEGIN \" + \"PRIVATE KEY-----\\n\"\n  \"{body}\")\n"), "PKCS#8"),
            ("k.py", format!("K = (\"-----BEGIN RSA\"\n     \" PRIVATE KEY-----\\n{body}\")\n"), "PKCS#1 RSA"),
            ("k.js", format!("k = '-----' + 'BEGIN' + ' EC PRIVATE KEY-----' + '{body}'\n"), "SEC1 EC"),
            ("k.json", format!("{{\"k\":\"\\u002d\\u002d\\u002d\\u002d\\u002dBEGIN PRIVATE KEY-----\\n{body}\"}}"), "PKCS#8"),
            ("k.json", format!("{{\"k\":\"\\u002d----BEGIN PRIVATE KEY----\\u002d\\n{body}\"}}"), "PKCS#8"),
            ("k.html", format!("&#45;----BEGIN PRIVATE KEY-----&#10;{body}"), "PKCS#8"),
            ("k.txt", format!("key=-----BEGIN%20ENCRYPTED%20PRIVATE%20KEY-----%0A{body}"), "PKCS#8 (encrypted)"),
            ("k.txt", format!("key=-----BEGIN+PRIVATE+KEY-----%0A{body}"), "PKCS#8"),
        ] {
            let (f, stats) = scan(name, text.as_bytes());
            assert_eq!((private(&f), stats.skipped_unreadable), (1, 0), "{text}");
            assert_eq!(f[0].name(), format!("private key ({format})"), "{text}");
            assert!(!format!("{f:?}").contains(&body[..12]) && !format!("{f:?}").contains('\u{dc}'), "{f:?}");
        }
        // A certificate split this way is read like any other.
        let cert = certificate("legacy-partner").replacen("-----BEGIN CERTIFICATE-----", "\"-----BEGIN \" + \"CERTIFICATE-----\\n\"", 1);
        assert_eq!(scan("c.py", cert.as_bytes()).0.len(), 1);
        // Another label with data after it counts; words, patterns and a
        // label that is put together at run time do not.
        for (text, unread) in [
            (format!("-----BEGIN M\u{dc}LL-----\n{body}\n"), 1),
            (format!("-----BEGIN <kind>-----\n{body}\n"), 1),
            (format!("re.compile('-----BEGIN [A-Z ]+ PRIVATE KEY-----')\nX = '{body}'\n"), 0),
            (format!("s = '-----BEGIN ' + label + ' PRIVATE KEY-----'\nX = '{body}'\n"), 0),
            ("text -----BEGIN \u{2026} PRIVATE KEY----- text\n".into(), 0),
        ] {
            let (f, stats) = scan("k.txt", text.as_bytes());
            assert_eq!((f.len(), stats.skipped_unreadable), (0, unread), "{text}");
        }
    }

    /// U1b-12: 1.9 MiB of public keys gave 240 MiB of reports.
    #[test]
    fn ssh_public_keys_past_the_limit_are_counted() {
        let key = [&[0, 0, 0, 11][..], b"ssh-ed25519", &[0, 0, 0, 32], &[7; 32]].concat();
        let line = format!("ssh-ed25519 {}\n", base64::engine::general_purpose::STANDARD.encode(key));
        for name in ["x.pub", "authorized_keys", "known_hosts"] {
            let (f, stats) = scan(name, line.repeat(MAX_FINDINGS).as_bytes());
            assert_eq!((f.len(), stats.skipped_unreadable), (MAX_FINDINGS, 0));
            let (f, stats) = scan(name, line.repeat(20_000).as_bytes());
            assert_eq!((f.len(), stats.skipped_unreadable), (MAX_FINDINGS, 1));
        }
    }

    #[test]
    fn u1_f12_sizes_are_exact_and_the_output_is_bounded() {
        let modulus = |first: u8, len: usize| {
            let mut m = vec![0x5a; len];
            m[0] = first;
            m
        };
        for (m, bits) in [(modulus(0x7f, 256), 2047), (modulus(0x01, 257), 2049), ([&[0u8][..], &modulus(0xff, 128)].concat(), 1024)] {
            let key = rsa_public(&m);
            assert_eq!(rsa_pkcs1_public_bits(&key), Some(bits));
            let f = scan_der("k.der", &spki(RSA_OID, &[5, 0], &key), now());
            assert_eq!(f[0].algorithm.as_ref().unwrap().name, format!("RSA-{bits}"));
        }
        let key = spki(EC_OID, &der(6, &[&[0x2b, 0x81, 4, 0, 0x23]]), &[4; 133]);
        let (_, parsed) = SubjectPublicKeyInfo::from_der(&key).unwrap();
        assert_eq!(spki_algorithm(&parsed).bits, Some(521));

        let (f, stats) = scan("many.pem", "-----BEGIN RSA PRIVATE KEY-----\n".repeat(60_000).as_bytes());
        assert_eq!((f.len(), stats.skipped_unreadable), (MAX_FINDINGS, 1));

        let (f, stats) = scan("many.ppk", "PuTTY-User-Key-File-3: ssh-rsa\n".repeat(3_000).as_bytes());
        assert_eq!((f.len(), stats.skipped_unreadable), (MAX_FINDINGS, 1));

        // Text of any length before the first block, also in UTF-16.
        let cert = certificate("legacy-partner");
        let long = format!("{}{cert}", "Data: some text\n".repeat(1000));
        let wide: Vec<u8> = [0xff, 0xfe].into_iter().chain(long.encode_utf16().flat_map(u16::to_le_bytes)).collect();
        for bytes in [long.as_bytes(), &wide] {
            let (f, stats) = scan("c.crt", bytes);
            assert_eq!((f.len(), stats.skipped_unreadable), (1, 0));
        }
    }

    #[test]
    fn pem_and_der_reading_is_linear() {
        let deep = |unit: &[u8]| unit.repeat((1 << 20) / unit.len());
        for bytes in [
            deep(b"-----BEGIN CERTIFICATE-----\n"),
            deep(b"-----BEGIN CERTIFICATE-----AAAA"),
            deep(b"-----BEGIN "),
            deep(b"-----"),
            deep(b"\0-----BEGIN X-----"),
            deep(b"PuTTY-User-Key-File-2: x\n"),
            deep(&[0x30, 0x03, 0x02, 0x01, 0x00]),
            deep(&[0x30, 0x82]),
            deep(&[0x30, 0x80]),
        ] {
            let started = std::time::Instant::now();
            scan("many.pem", &bytes);
            let took = started.elapsed();
            assert!(took < std::time::Duration::from_secs(8), "{:?}: {took:?}", &bytes[..20]);
        }
    }

    #[test]
    fn u1_f5_a_hostile_certificate_name_is_stored_without_control_characters() {
        // The issuer's and the subject's text, with bytes of the same length.
        let mut cert = to_der(&certificate("legacy-partner"));
        let (from, to) = (b"legacy", b"\x1b[2J\x07\n");
        let places: Vec<usize> = cert.windows(from.len()).enumerate().filter(|(_, w)| w == from).map(|(i, _)| i).collect();
        assert!(!places.is_empty());
        for at in places {
            cert[at..at + to.len()].copy_from_slice(to);
        }
        let f = scan_der("c.der", &cert, now());
        let AssetKind::Certificate(c) = &f[0].asset else { panic!() };
        for s in [&c.subject, &c.issuer, &f[0].name(), &f[0].evidence] {
            assert!(!s.contains(aegisq_core::untrusted::is_unsafe_char), "{s:?}");
        }
    }
}
