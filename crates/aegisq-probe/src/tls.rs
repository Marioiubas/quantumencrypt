//! TLS key-exchange probing with rustls.
//!
//! For one endpoint the probe completes a few ordinary handshakes and then
//! closes each connection with `close_notify`; no application data is sent.
//!
//! | Handshake | Client offers | Learns |
//! |---|---|---|
//! | one per group | that group only, TLS 1.3 | which groups the server accepts |
//! | "modern client" | X25519MLKEM768, then X25519, P-256 | what a PQ-capable client actually gets |
//!
//! Whether clients can still use TLS 1.2, where no PQ key exchange exists, is
//! asked last, with the fixed ClientHello of [`crate::tls12`] and no handshake.
//!
//! Each answer is one of three ([`Verdict`]): accepted, refused, or not
//! determined with the reason. Only an alert that says so before the server
//! has chosen anything is a refusal; a timeout, a closed connection or any
//! other error shows nothing about what the server accepts.
//!
//! The server's certificate is recorded, not validated: the probe must work
//! against internal CAs, and it sends nothing that needs protecting. Handshake
//! signatures are still verified against the presented certificate. When that
//! fails, the certificate is kept as evidence, marked as not verified.

use crate::legacy::Verdict;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{aws_lc_rs, CryptoProvider, SupportedKxGroup, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{AlertDescription, PeerIncompatible};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, SupportedProtocolVersion};
use std::net::TcpStream;
use std::sync::{Arc, Mutex, PoisonError};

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

/// The certificates the server presented, leaf first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Presented {
    pub chain: Vec<Vec<u8>>,
    /// Why no handshake that presented them was completed, if none was: then
    /// nothing shows that the server holds the leaf's private key.
    pub unverified: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TlsObservation {
    /// Each probed group and the answer to a TLS 1.3 handshake offering only it.
    pub groups: Vec<(String, Verdict)>,
    /// The handshake of a PQ-capable client, or why it failed.
    pub modern: Option<Result<Handshake, String>>,
    /// The answer to a TLS 1.2 ClientHello ([`crate::tls12`]).
    pub tls12: Option<Verdict>,
    /// From the PQ-capable client's handshake, or else from the first
    /// handshake that showed any.
    pub presented: Option<Presented>,
}

/// Where [`RecordOnly`] leaves the certificates, for a handshake that fails.
type Seen = Arc<Mutex<Vec<Vec<u8>>>>;

/// Records the certificate without validating it; verifies handshake
/// signatures against it.
#[derive(Debug)]
struct RecordOnly(WebPkiSupportedAlgorithms, Seen);

impl ServerCertVerifier for RecordOnly {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        *self.1.lock().unwrap_or_else(PoisonError::into_inner) =
            std::iter::once(end_entity).chain(intermediates).map(|c| c.as_ref().to_vec()).collect();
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

fn config(
    groups: Vec<&'static dyn SupportedKxGroup>,
    versions: &[&'static SupportedProtocolVersion],
    seen: Seen,
) -> Result<Arc<ClientConfig>, String> {
    let base = aws_lc_rs::default_provider();
    let verifier = Arc::new(RecordOnly(base.signature_verification_algorithms, seen));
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

/// Why a handshake was not completed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Failure {
    pub why: String,
    /// The server refused what was offered, rather than failing later or for
    /// another reason.
    pub refused: bool,
    /// The certificates it had presented by then.
    pub chain: Vec<Vec<u8>>,
}

impl From<String> for Failure {
    fn from(why: String) -> Self {
        Failure { why, ..Default::default() }
    }
}

/// Whether `e` is the server's refusal of the offered version or groups
/// (RFC 8446 sections 4.1.1 and 4.2.1), given that it has chosen neither yet.
fn is_refusal(e: &rustls::Error) -> bool {
    use rustls::Error::{AlertReceived, PeerIncompatible as Incompatible};
    matches!(
        e,
        AlertReceived(AlertDescription::HandshakeFailure | AlertDescription::ProtocolVersion | AlertDescription::InsufficientSecurity)
            // It answered a TLS 1.3 ClientHello with an older version.
            | Incompatible(PeerIncompatible::ServerTlsVersionIsDisabledByOurConfig | PeerIncompatible::ServerDoesNotSupportTls12Or13)
    )
}

/// The reason a handshake failed, for text.
fn reason(e: &std::io::Error) -> String {
    use std::io::ErrorKind::{TimedOut, UnexpectedEof, WouldBlock};
    match e.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>()) {
        // rustls says "BadSignature" for a key it does not take, too.
        Some(rustls::Error::InvalidCertificate(why)) => format!(
            "the handshake signature could not be verified with the presented certificate ({why:?}): the server may not hold its \
             key, or the certificate is of a kind the probe cannot verify, such as an RSA key below 2048 bits or X.509 version 1"
        ),
        Some(e) => e.to_string(),
        None if matches!(e.kind(), TimedOut | WouldBlock) => "the server did not finish within the probe timeout".into(),
        None if e.kind() == UnexpectedEof => "the server closed the connection during the handshake".into(),
        None => e.to_string(),
    }
}

/// Complete one handshake over a fresh connection from `connect`.
pub fn handshake(
    host: &str,
    connect: &mut dyn FnMut() -> std::io::Result<TcpStream>,
    groups: Vec<&'static dyn SupportedKxGroup>,
    versions: &[&'static SupportedProtocolVersion],
) -> Result<Result<Handshake, Failure>, Unreachable> {
    let seen = Seen::default();
    let cfg = match config(groups, versions, seen.clone()) {
        Ok(c) => c,
        Err(e) => return Ok(Err(e.into())),
    };
    let name = match ServerName::try_from(host.to_string()) {
        Ok(n) => n,
        Err(e) => return Ok(Err(format!("invalid server name: {e}").into())),
    };
    let mut sock = connect().map_err(|e| Unreachable(e.to_string()))?;
    let mut conn = match ClientConnection::new(cfg, name) {
        Ok(c) => c,
        Err(e) => return Ok(Err(e.to_string().into())),
    };
    // The whole handshake within one timeout, not one timeout per read
    // (AQ-07).
    let until = crate::legacy::deadline(&sock);
    let mut io = crate::legacy::ByDeadline { s: &mut sock, until };
    while conn.is_handshaking() {
        if let Err(e) = conn.complete_io(&mut io) {
            let refusal = e.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>()).is_some_and(is_refusal);
            return Ok(Err(Failure {
                why: reason(&e),
                // After its ServerHello an alert is about something else.
                refused: refusal && conn.protocol_version().is_none(),
                chain: std::mem::take(&mut seen.lock().unwrap_or_else(PoisonError::into_inner)),
            }));
        }
    }
    let hs = Handshake {
        group: conn.negotiated_key_exchange_group().map(group_name),
        version: conn.protocol_version().map(|v| format!("{v:?}").replace("TLSv1_", "TLS 1.")),
        suite: conn.negotiated_cipher_suite().map(|s| format!("{:?}", s.suite()).replace("TLS13_", "TLS_")),
        chain: conn.peer_certificates().map(|c| c.iter().map(|d| d.as_ref().to_vec()).collect()).unwrap_or_default(),
    };
    conn.send_close_notify();
    let _ = conn.complete_io(&mut io);
    Ok(Ok(hs))
}

/// Probe one endpoint. `Err` means it could not be reached at all.
pub fn probe(host: &str, connect: &mut dyn FnMut() -> std::io::Result<TcpStream>) -> Result<TlsObservation, Unreachable> {
    use rustls::version::{TLS12, TLS13};
    let mut obs = TlsObservation::default();
    // Certificates of completed handshakes, and of others.
    let (mut verified, mut unverified) = (None, None);
    let mut keep = |r: &Result<Handshake, Failure>| match r {
        Ok(hs) => verified = verified.take().or_else(|| Some(Presented { chain: hs.chain.clone(), unverified: None })),
        Err(f) if f.chain.is_empty() => {}
        Err(f) => unverified = unverified.take().or_else(|| Some(Presented { chain: f.chain.clone(), unverified: Some(f.why.clone()) })),
    };
    for g in probe_groups() {
        let r = handshake(host, connect, vec![g], &[&TLS13])?;
        keep(&r);
        let verdict = match r {
            Ok(hs) => Verdict::Accepted { cipher: hs.suite.unwrap_or_default() },
            Err(f) if f.refused => Verdict::NotAccepted(f.why),
            Err(f) => Verdict::Unknown(f.why),
        };
        obs.groups.push((group_name(g), verdict));
    }
    let modern = handshake(host, connect, modern_client_groups(), &[&TLS13, &TLS12])?;
    keep(&modern);
    obs.presented = match &modern {
        Ok(hs) => Some(Presented { chain: hs.chain.clone(), unverified: None }),
        Err(_) => verified.or(unverified),
    };
    obs.modern = Some(modern.map_err(|f| f.why));
    let sock = connect().map_err(|e| Unreachable(e.to_string()))?;
    obs.tls12 = Some(crate::tls12::check(host, sock));
    Ok(obs)
}

#[cfg(test)]
mod deadline_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::time::{Duration, Instant};

    /// AQ-07: a server that answers the ClientHello one byte at a time is
    /// cut off at one read timeout for the whole handshake.
    #[test]
    fn a_trickling_handshake_is_cut_off_at_one_timeout() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut c, _) = listener.accept().unwrap();
            let mut hello = [0u8; 2048];
            let _ = c.read(&mut hello);
            // A handshake record header promising 16 KiB, then a byte
            // every 50 ms.
            let _ = c.write_all(&[22, 3, 3, 0x40, 0, 2]);
            for _ in 0..150 {
                if c.write_all(&[0]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let started = Instant::now();
        let r = handshake(
            "bank.example",
            &mut || {
                let s = TcpStream::connect(addr)?;
                s.set_read_timeout(Some(Duration::from_millis(400)))?;
                Ok(s)
            },
            probe_groups().into_iter().take(1).collect(),
            &[&rustls::version::TLS13],
        );
        let took = started.elapsed();
        assert!(matches!(r, Ok(Err(_))), "{:?}", r.map(|h| h.map(|_| ())).map_err(|_| ()));
        assert!(took < Duration::from_secs(2), "took {took:?}");
        let _ = server.join();
    }
}
