//! TLS key-exchange probing with rustls.
//!
//! For one endpoint the probe completes a few ordinary handshakes and then
//! closes each connection with `close_notify`; no application data is sent.
//!
//! | Handshake | Client offers | Learns |
//! |---|---|---|
//! | one per group | that group only, TLS 1.3 | which groups the server accepts |
//! | "modern client" | X25519MLKEM768, then X25519, P-256 | what a PQ-capable client actually gets |
//! | TLS 1.2 | classical groups, TLS 1.2 only | whether clients can still use TLS 1.2 (no PQ key exchange exists there) |
//!
//! The server's certificate is recorded, not validated: the probe must work
//! against internal CAs, and it sends nothing that needs protecting. Handshake
//! signatures are still verified against the presented certificate.

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{aws_lc_rs, CryptoProvider, SupportedKxGroup, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, SupportedProtocolVersion};
use std::net::TcpStream;
use std::sync::Arc;

/// Groups tried one at a time, hybrids first.
pub fn probe_groups() -> Vec<&'static dyn SupportedKxGroup> {
    use aws_lc_rs::kx_group::*;
    vec![X25519MLKEM768, SECP256R1MLKEM768, X25519, SECP256R1, SECP384R1]
}

/// What a current PQ-capable client (browsers, OpenSSL 3.5) offers.
fn modern_client_groups() -> Vec<&'static dyn SupportedKxGroup> {
    use aws_lc_rs::kx_group::*;
    vec![X25519MLKEM768, X25519, SECP256R1]
}

/// Names of [`modern_client_groups`], in the order offered.
pub fn modern_client_group_names() -> Vec<String> {
    modern_client_groups().into_iter().map(group_name).collect()
}

/// rustls names some groups differently from the IANA registry.
pub fn group_name(g: &dyn SupportedKxGroup) -> String {
    match format!("{:?}", g.name()).as_str() {
        "secp256r1MLKEM768" => "SecP256r1MLKEM768".into(),
        other => other.to_string(),
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Handshake {
    pub group: Option<String>,
    pub version: Option<String>,
    pub suite: Option<String>,
    /// DER certificates as presented, leaf first.
    pub chain: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TlsObservation {
    /// Each probed group and whether a TLS 1.3 handshake offering only it succeeded.
    pub groups: Vec<(String, bool)>,
    /// The handshake of a PQ-capable client, or why it failed.
    pub modern: Option<Result<Handshake, String>>,
    /// Whether a TLS 1.2-only handshake succeeded.
    pub tls12: Option<bool>,
}

/// Records the certificate without validating it; verifies handshake
/// signatures against it.
#[derive(Debug)]
struct RecordOnly(WebPkiSupportedAlgorithms);

impl ServerCertVerifier for RecordOnly {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

fn config(groups: Vec<&'static dyn SupportedKxGroup>, versions: &[&'static SupportedProtocolVersion]) -> Result<Arc<ClientConfig>, String> {
    let base = aws_lc_rs::default_provider();
    let verifier = Arc::new(RecordOnly(base.signature_verification_algorithms));
    let provider = CryptoProvider { kx_groups: groups, ..base };
    let cfg = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Errors from establishing the TCP connection, as opposed to the handshake.
#[derive(Debug)]
pub struct Unreachable(pub String);

/// Complete one handshake over a fresh connection from `connect`.
pub fn handshake(
    host: &str,
    connect: &mut dyn FnMut() -> std::io::Result<TcpStream>,
    groups: Vec<&'static dyn SupportedKxGroup>,
    versions: &[&'static SupportedProtocolVersion],
) -> Result<Result<Handshake, String>, Unreachable> {
    let cfg = match config(groups, versions) {
        Ok(c) => c,
        Err(e) => return Ok(Err(e)),
    };
    let name = match ServerName::try_from(host.to_string()) {
        Ok(n) => n,
        Err(e) => return Ok(Err(format!("invalid server name: {e}"))),
    };
    let mut sock = connect().map_err(|e| Unreachable(e.to_string()))?;
    let mut conn = match ClientConnection::new(cfg, name) {
        Ok(c) => c,
        Err(e) => return Ok(Err(e.to_string())),
    };
    while conn.is_handshaking() {
        if let Err(e) = conn.complete_io(&mut sock) {
            return Ok(Err(e.to_string()));
        }
    }
    let hs = Handshake {
        group: conn.negotiated_key_exchange_group().map(group_name),
        version: conn.protocol_version().map(|v| format!("{v:?}").replace("TLSv1_", "TLS 1.")),
        suite: conn.negotiated_cipher_suite().map(|s| format!("{:?}", s.suite()).replace("TLS13_", "TLS_")),
        chain: conn.peer_certificates().map(|c| c.iter().map(|d| d.as_ref().to_vec()).collect()).unwrap_or_default(),
    };
    conn.send_close_notify();
    let _ = conn.complete_io(&mut sock);
    Ok(Ok(hs))
}

/// Probe one endpoint. `Err` means it could not be reached at all.
pub fn probe(host: &str, connect: &mut dyn FnMut() -> std::io::Result<TcpStream>) -> Result<TlsObservation, Unreachable> {
    use rustls::version::{TLS12, TLS13};
    let mut obs = TlsObservation::default();
    for g in probe_groups() {
        let ok = handshake(host, connect, vec![g], &[&TLS13])?.is_ok();
        obs.groups.push((group_name(g), ok));
    }
    obs.modern = Some(handshake(host, connect, modern_client_groups(), &[&TLS13, &TLS12])?);
    use aws_lc_rs::kx_group::{SECP256R1, SECP384R1, X25519};
    obs.tls12 = Some(handshake(host, connect, vec![X25519, SECP256R1, SECP384R1], &[&TLS12])?.is_ok());
    Ok(obs)
}
