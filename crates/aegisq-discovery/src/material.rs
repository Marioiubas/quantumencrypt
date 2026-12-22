//! Certificates and key material.
//!
//! Safety rule: **private key contents are never decoded.** Private keys are
//! recognised from their PEM / OpenSSH armour header alone, and only the
//! header line is recorded. Certificates and public keys are parsed fully,
//! since they are public by design.

use ::time::format_description::well_known::Rfc3339;
use ::time::OffsetDateTime;
use aegisq_core::algorithm::{self as alg, Algorithm};
use aegisq_core::{AssetKind, CertificateInfo, Finding, KeyMaterialKind, Location, Usage};
use base64::Engine;
use std::sync::LazyLock;
use x509_parser::prelude::*;

fn loc(path: &str, line: usize) -> Location {
    Location { path: path.to_string(), line: Some(line) }
}

/// Algorithm for a SubjectPublicKeyInfo, plus key size in bits when known.
fn spki_algorithm(spki: &SubjectPublicKeyInfo) -> (Option<Algorithm>, Option<u32>) {
    let oid = spki.algorithm.algorithm.to_id_string();
    match oid.as_str() {
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => {
            // Both hold an `RSAPublicKey` (RFC 3279 and RFC 4055);
            // `spki.parsed()` reads it for the first only.
            let bits = rsa_pkcs1_public_bits(&spki.subject_public_key.data);
            (Some(alg::rsa(bits)), bits)
        }
        "1.2.840.10045.2.1" => {
            let curve = spki.algorithm.parameters.as_ref().and_then(|p| p.as_oid().ok()).map(|o| o.to_id_string()).unwrap_or_default();
            let a = alg::ec_public_key(&curve);
            let bits = a.classical_bits.map(|b| b as u32 * 2);
            (Some(a), bits)
        }
        other => (alg::from_oid(other).and_then(|v| v.into_iter().next()), None),
    }
}

fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&Rfc3339).unwrap_or_default()
}

fn certificate_finding(path: &str, line: usize, cert: &X509Certificate, format: &str, now: OffsetDateTime) -> Finding {
    let (pk_alg, pk_bits) = spki_algorithm(cert.public_key());
    let sig_oid = cert.signature_algorithm.algorithm.to_id_string();
    let sig = alg::from_oid(&sig_oid);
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
    let primary = pk_alg.or(sig_alg);
    let mut f = Finding::new(AssetKind::Certificate(Box::new(info)), primary, Usage::Authentication, loc(path, line), "x509.certificate")
        .with_evidence(&format!("subject: {subject}"));
    if sig.is_none() {
        f = f.with_note(format!("unrecognised signature algorithm OID {sig_oid}"));
    }
    with_undecoded_note(f)
}

static PEM_PRIVATE: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"-----BEGIN ((?:[A-Z0-9]+ )*)PRIVATE KEY-----").unwrap());

fn private_key_format(prefix: &str) -> (String, Option<Algorithm>) {
    match prefix.trim() {
        "RSA" => ("PKCS#1 RSA".into(), Some(alg::rsa(None))),
        "EC" => ("SEC1 EC".into(), Some(alg::ecdsa(None))),
        "DSA" => ("DSA".into(), Some(alg::dsa())),
        "OPENSSH" => ("OpenSSH".into(), None),
        "ENCRYPTED" => ("PKCS#8 (encrypted)".into(), None),
        "" => ("PKCS#8".into(), None),
        other => (other.to_string(), None),
    }
}

/// Scan text for certificates, PEM public keys and private key headers.
pub fn scan_pem_text(path: &str, text: &str, now: OffsetDateTime) -> Vec<Finding> {
    let mut out = Vec::new();

    // Private keys: header only.
    for (i, line) in text.lines().enumerate() {
        if let Some(c) = PEM_PRIVATE.captures(line) {
            let (format, algo) = private_key_format(c.get(1).map(|m| m.as_str()).unwrap_or(""));
            out.push(
                Finding::new(
                    AssetKind::KeyMaterial { kind: KeyMaterialKind::PrivateKey, format },
                    algo,
                    Usage::Unknown,
                    loc(path, i + 1),
                    "pem.private-key",
                )
                // Only the header itself: the rest of the line can hold body
                // text (a one-line PEM, JSON with escaped newlines, a string
                // constant in a binary), so it is never recorded.
                .with_evidence(c.get(0).map(|m| m.as_str()).unwrap_or_default())
                .with_note("contents not read: AegisQ never decodes private key material"),
            );
        }
    }

    // Certificates and public keys: decode only these labels.
    for label in ["CERTIFICATE", "PUBLIC KEY", "RSA PUBLIC KEY"] {
        let begin = format!("-----BEGIN {label}-----");
        let end = format!("-----END {label}-----");
        let mut search_from = 0usize;
        // Newlines before `counted`, counted on from the previous block, not
        // from the start of the text for every block (quadratic; AQ-16).
        let (mut counted, mut newlines) = (0usize, 0usize);
        while let Some(start) = text[search_from..].find(&begin).map(|s| s + search_from) {
            let body_start = start + begin.len();
            let Some(stop) = text[body_start..].find(&end).map(|s| s + body_start) else { break };
            search_from = stop + end.len();
            newlines += text.as_bytes()[counted..start].iter().filter(|&&b| b == b'\n').count();
            counted = start;
            // As `text[..start].lines().count() + 1` gave: a header in the
            // middle of a line counts that line as one more.
            let mid_line = start > 0 && text.as_bytes()[start - 1] != b'\n';
            let line = newlines + usize::from(mid_line) + 1;
            let b64: String = text[body_start..stop].chars().filter(|c| !c.is_whitespace()).collect();
            let Ok(der) = base64::engine::general_purpose::STANDARD.decode(b64.as_bytes()) else { continue };
            match label {
                "CERTIFICATE" => {
                    if let Ok((_, cert)) = X509Certificate::from_der(&der) {
                        out.push(certificate_finding(path, line, &cert, "X.509 (PEM)", now));
                    }
                }
                "PUBLIC KEY" => {
                    if let Ok((_, spki)) = SubjectPublicKeyInfo::from_der(&der) {
                        let (a, _) = spki_algorithm(&spki);
                        out.push(with_undecoded_note(
                            Finding::new(
                                AssetKind::KeyMaterial { kind: KeyMaterialKind::PublicKey, format: "SPKI (PEM)".into() },
                                a,
                                Usage::Unknown,
                                loc(path, line),
                                "pem.public-key",
                            )
                            .with_evidence(&begin),
                        ));
                    }
                }
                _ => {
                    let bits = rsa_pkcs1_public_bits(&der);
                    let f = Finding::new(
                        AssetKind::KeyMaterial { kind: KeyMaterialKind::PublicKey, format: "PKCS#1 RSA (PEM)".into() },
                        Some(alg::rsa(bits)),
                        Usage::Unknown,
                        loc(path, line),
                        "pem.public-key",
                    )
                    .with_evidence(&begin);
                    out.push(with_undecoded_note(f));
                }
            }
        }
    }
    out
}

/// Size of the modulus in a DER `RSAPublicKey` (PKCS#1). `None` if it does
/// not decode, or its modulus is empty or negative (`key_size` is then 0).
fn rsa_pkcs1_public_bits(der: &[u8]) -> Option<u32> {
    let (_, rsa) = x509_parser::public_key::RSAPublicKey::from_der(der).ok()?;
    Some(rsa.key_size() as u32).filter(|bits| *bits > 0)
}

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
        f.with_note("the key does not decode: its size is not known")
    } else {
        f
    }
}

/// Parse a DER-encoded certificate file.
pub fn scan_der(path: &str, bytes: &[u8], now: OffsetDateTime) -> Vec<Finding> {
    match X509Certificate::from_der(bytes) {
        Ok((_, cert)) => vec![certificate_finding(path, 1, &cert, "X.509 (DER)", now)],
        Err(_) => vec![],
    }
}

/// How the type of an OpenSSH certificate ends.
const SSH_CERT: &str = "-cert-v01@openssh.com";

static SSH_PUB: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"(?:^|\s)(?P<type>(?:ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519|sk-ecdsa-sha2-nistp256)-cert-v01@openssh\.com|ssh-rsa|ssh-dss|ssh-ed25519|ssh-ed448|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com|ssh-mldsa\S*)\s+(?P<blob>AAAA[0-9A-Za-z+/=]+)").unwrap()
});

/// A word and key data, as in a line for a key of any type: the data starts
/// with the length of the type's name, so with `AAAA`.
static SSH_ANY: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"\S\s+AAAA[0-9A-Za-z+/=]+").unwrap());

/// Reads the length-prefixed strings of SSH key data (RFC 4251 section 5).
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

    fn skip_strings(&mut self, n: usize) -> Option<()> {
        (0..n).try_for_each(|_| self.string().map(|_| ()))
    }
}

/// The modulus size of an RSA key from its SSH fields, `e` and `n`. `None` if
/// they do not decode, or the modulus is zero or negative.
fn ssh_rsa_bits(fields: &[u8]) -> Option<u32> {
    let mut r = SshReader(fields);
    let _e = r.string()?;
    let n = r.string()?;
    if n.first().is_some_and(|b| b & 0x80 != 0) {
        return None;
    }
    let n = &n[n.iter().position(|b| *b != 0)?..];
    Some((n.len() as u32 - 1) * 8 + (8 - n[0].leading_zeros()))
}

/// The key of the authority that signed an OpenSSH certificate: its type and
/// its fields. `fields` are those of the certificate from the key it
/// certifies on, of type `base`. The order is that of OpenSSH's
/// PROTOCOL.certkeys. `None` if the certificate does not decode, or that key
/// is not of a type AegisQ knows. Nothing else of the certificate is kept.
fn ssh_authority_key<'a>(base: &str, fields: &'a [u8]) -> Option<(&'a str, &'a [u8])> {
    let mut r = SshReader(fields);
    r.skip_strings(match base {
        "ssh-ed25519" => 1,
        "ssh-dss" => 4,
        "sk-ecdsa-sha2-nistp256" => 3,
        // e and n; a curve and a point; a point and an application.
        _ => 2,
    })?;
    r.bytes(8 + 4)?; // serial, kind of certificate
    r.skip_strings(2)?; // key id, principals
    r.bytes(8 + 8)?; // validity
    r.skip_strings(3)?; // critical options, extensions, reserved
    let mut key = SshReader(r.string()?);
    r.string()?; // signature
    let ty = std::str::from_utf8(key.string()?).ok()?;
    let known = ty.len() <= 64
        && ty.bytes().all(|b| b.is_ascii_graphic())
        && !ty.ends_with(SSH_CERT)
        && SSH_PUB.captures(&format!("{ty} AAAAA")).is_some_and(|c| &c["type"] == ty);
    known.then_some((ty, key.0))
}

/// The keys in one line of an SSH key file, and whether all of them were
/// read. `None` if the line has no key of a type AegisQ knows.
fn ssh_line(line: &str) -> Option<(Vec<SshKey>, bool)> {
    let c = SSH_PUB.captures(line)?;
    let ty = &c["type"];
    let data = base64::engine::general_purpose::STANDARD.decode(&c["blob"]).unwrap_or_default();
    let mut r = SshReader(&data);
    let decodes = r.string() == Some(ty.as_bytes());
    let key = |ty: &str, of: &str, fields: Option<&[u8]>, note| {
        let algorithm = if of == "ssh-rsa" { Some(alg::rsa(fields.and_then(ssh_rsa_bits))) } else { alg::identify(of) };
        SshKey { ty: ty.to_string(), algorithm, note }
    };
    let Some(base) = ty.strip_suffix(SSH_CERT) else {
        let key = key(ty, ty, decodes.then_some(r.0), None);
        let read = !key.is_undecoded_rsa();
        return Some((vec![key], read));
    };
    // A nonce comes before the certified key.
    let fields = if decodes { r.string().map(|_| r.0) } else { None };
    let certified = key(ty, base, fields, Some(SSH_CERTIFIED));
    let mut read = !certified.is_undecoded_rsa();
    let mut keys = vec![certified];
    match fields.and_then(|f| ssh_authority_key(base, f)) {
        Some((ty, fields)) => {
            let authority = key(ty, ty, Some(fields), Some(SSH_AUTHORITY));
            read &= !authority.is_undecoded_rsa();
            keys.push(authority);
        }
        None => read = false,
    }
    Some((keys, read))
}

const SSH_CERTIFIED: &str = "an OpenSSH certificate: the key it certifies";
const SSH_AUTHORITY: &str = "the key of the authority that signed an OpenSSH certificate";

/// A key in a line of an SSH key file: its type as written, and what the
/// finding says of its place in a certificate.
struct SshKey {
    ty: String,
    algorithm: Option<Algorithm>,
    note: Option<&'static str>,
}

impl SshKey {
    fn is_undecoded_rsa(&self) -> bool {
        self.algorithm.as_ref().is_some_and(|a| a.family == alg::Family::Rsa && a.parameter_set.is_none())
    }
}

/// Scan `authorized_keys`, `known_hosts` and `*.pub` files. A certificate
/// gives two findings: the key it certifies, and its authority's key.
pub fn scan_ssh_public_keys(path: &str, text: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim_start().starts_with('#') {
            continue;
        }
        for key in ssh_line(line).into_iter().flat_map(|(keys, _)| keys) {
            let detector = if key.note == Some(SSH_AUTHORITY) { "ssh.certificate-authority-key" } else { "ssh.public-key" };
            let mut f = Finding::new(
                AssetKind::KeyMaterial { kind: KeyMaterialKind::PublicKey, format: format!("OpenSSH {}", key.ty) },
                key.algorithm,
                Usage::Authentication,
                loc(path, i + 1),
                detector,
            )
            .with_evidence(&key.ty);
            if let Some(note) = key.note {
                f = f.with_note(note);
            }
            out.push(with_undecoded_note(f));
        }
    }
    out
}

/// Lines for an SSH key that [`scan_ssh_public_keys`] did not read, or not in
/// full: an RSA key or a certificate does not decode, the key's type (or its
/// authority's) is not one it knows, or an RSA type is named and the key data
/// is missing or damaged at its start.
pub(crate) fn unread_ssh_lines(text: &str) -> usize {
    let rsa = |w: &str| w.strip_suffix(SSH_CERT).unwrap_or(w) == "ssh-rsa";
    text.lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .filter(|l| match ssh_line(l) {
            Some((_, read)) => !read,
            None => SSH_ANY.is_match(l) || l.split_whitespace().any(rsa),
        })
        .count()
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
        assert_eq!(ssh_rsa_bits(&blob["ssh-rsa".len() + 4..]), Some(2048));
        let f = scan_ssh_public_keys("authorized_keys", &format!("ssh-rsa {b64} ops@bank\n"));
        assert_eq!(f[0].algorithm.as_ref().unwrap().name, "RSA-2048");
    }

    #[test]
    fn ssh_ed25519() {
        let f = scan_ssh_public_keys("id.pub", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample a@b\n");
        assert_eq!(f[0].algorithm.as_ref().unwrap().name, "Ed25519");
    }
}
