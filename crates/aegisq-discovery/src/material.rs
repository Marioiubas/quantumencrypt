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
    let primary = pk_alg.or(sig_alg);
    let mut f = Finding::new(AssetKind::Certificate(Box::new(info)), primary, Usage::Authentication, loc(path, line), "x509.certificate")
        .with_evidence(&format!("subject: {subject}"));
    if sig.is_none() {
        f = f.with_note(format!("unrecognised signature algorithm OID {sig_oid}"));
    }
    if let Some(note) = digest_note {
        f = f.with_note(note);
    }
    with_undecoded_note(f)
}

static PEM_PRIVATE: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"-----BEGIN ((?:[A-Z0-9]+ )*)PRIVATE KEY-----").unwrap());

/// The longest private key label repeated in a finding. The labels in use are
/// far shorter; a longer one would not fit in the evidence, which would then
/// end inside the label instead of with the header's dashes.
const MAX_LABEL: usize = 64;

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
            let mut header = c.get(0).map(|m| m.as_str()).unwrap_or_default();
            let (mut format, algo) = private_key_format(c.get(1).map(|m| m.as_str()).unwrap_or(""));
            if header.len() > "-----BEGIN -----".len() + MAX_LABEL {
                format = "label too long to show".into();
                header = "-----BEGIN ... PRIVATE KEY-----";
            }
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
                .with_evidence(header)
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
    let algorithm = if of == "ssh-rsa" { Some(alg::rsa(fields.and_then(|f| ssh_modulus_bits(f.get(1)?)))) } else { alg::identify(of) };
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
pub(crate) fn read_ssh_public_keys(path: &str, text: &str) -> (Vec<Finding>, usize) {
    let rsa = |w: &str| w.strip_suffix(SSH_CERT).unwrap_or(w) == "ssh-rsa";
    let (mut out, mut unread) = (Vec::new(), 0);
    for (i, line) in text.lines().enumerate() {
        if line.trim_start().starts_with('#') {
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
}
