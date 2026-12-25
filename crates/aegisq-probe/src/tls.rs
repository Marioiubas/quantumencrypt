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
//! has chosen anything is a refusal; a timeout, a closed connection, a
//! connection that was not made after the first one, or any other error shows
//! nothing about what the server accepts. A server that chooses an older
//! version than the ones offered has shown that it uses that version
//! ([`Older`]).
//!
//! The server's certificate is recorded, not validated: the probe must work
//! against internal CAs, and it sends nothing that needs protecting. Handshake
//! signatures are still verified against the presented certificate. When that
//! fails, the certificate is kept as evidence, marked as not verified. A server
//! can present another chain in another handshake (several servers behind one
//! address, a certificate that is being replaced), so every different chain is
//! kept, whatever became of the other handshakes. The certificates behind the
//! ServerHello of [`crate::tls12`] and [`crate::legacy`] are not read.

use crate::legacy::{self, Older, Verdict};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::ResolvesClientCert;
use rustls::crypto::{aws_lc_rs, CryptoProvider, SupportedKxGroup, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::sign::CertifiedKey;
use rustls::{AlertDescription, PeerIncompatible, ProtocolVersion};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, SupportedProtocolVersion};
use std::io::{self, Read, Write};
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

/// A certificate chain the server presented, leaf first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Presented {
    pub chain: Vec<Vec<u8>>,
    /// Why no handshake that presented it was completed, if none was: then
    /// nothing shows that the server holds the leaf's private key.
    pub unverified: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TlsObservation {
    /// Each probed group and the answer to a TLS 1.3 handshake offering only it.
    pub groups: Vec<(String, Verdict)>,
    /// The handshake of a PQ-capable client, or why it failed.
    pub modern: Option<Result<Handshake, Failure>>,
    /// The answer to a TLS 1.2 ClientHello ([`crate::tls12`]).
    pub tls12: Option<Verdict>,
    /// Every different chain that any handshake showed: that of a completed
    /// PQ-capable client first, then those of other completed handshakes, then
    /// the rest, each in the order seen.
    pub presented: Vec<Presented>,
}

/// What [`RecordOnly`] saw of a handshake that may fail later.
#[derive(Debug, Default)]
struct Evidence {
    chain: Vec<Vec<u8>>,
    /// The server's signature fitted its certificate.
    signed: bool,
    /// The server asked for a client certificate.
    asked: bool,
}

type Seen = Arc<Mutex<Evidence>>;

fn evidence(seen: &Seen) -> std::sync::MutexGuard<'_, Evidence> {
    seen.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Has no certificate for a server that asks for one, and records that it did.
#[derive(Debug)]
struct NoneToShow(Seen);

impl ResolvesClientCert for NoneToShow {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        evidence(&self.0).asked = true;
        None
    }

    fn has_certs(&self) -> bool {
        false
    }
}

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
        evidence(&self.1).chain = std::iter::once(end_entity).chain(intermediates).map(|c| c.as_ref().to_vec()).collect();
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let ok = rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0)?;
        evidence(&self.1).signed = true;
        Ok(ok)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let ok = rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0)?;
        evidence(&self.1).signed = true;
        Ok(ok)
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
    let verifier = Arc::new(RecordOnly(base.signature_verification_algorithms, seen.clone()));
    let provider = CryptoProvider { kx_groups: groups, ..base };
    let cfg = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_cert_resolver(Arc::new(NoneToShow(seen)));
    Ok(Arc::new(cfg))
}

/// Errors from establishing the TCP connection, as opposed to the handshake.
#[derive(Debug)]
pub struct Unreachable(pub io::Error);

/// Why a handshake was not completed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Failure {
    pub why: String,
    /// The server's refusal of what was offered, rather than a later failure
    /// or one for another reason.
    pub refused: Option<Refusal>,
    /// The version older than the ones offered that the server chose.
    pub older: Option<Older>,
    /// The server had chosen TLS 1.2, which was offered, before the failure.
    pub chose_tls12: bool,
    /// The server proved that it holds the key of its certificate, asked for
    /// one of the client, and ended the handshake with an alert about that.
    pub wants_client_certificate: bool,
    /// The certificates it had presented by then.
    pub chain: Vec<Vec<u8>>,
}

/// What the alert of a refusal says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// `protocol_version`.
    Version,
    /// `handshake_failure` or `insufficient_security`: nothing offered fits.
    /// That can be the group, but also, for example, the signature algorithms
    /// the server's certificate needs (RFC 8446 section 4.4.2.2).
    NoCommonParameters,
}

impl Failure {
    /// Whether the failure still shows what a client with this offer gets: a
    /// refusal, an older version, or TLS 1.2, whose key exchange is classical,
    /// from a server that only takes clients with a certificate. Any other end
    /// of a TLS 1.2 handshake (a signature that does not fit, a timeout, a
    /// closed connection) is none: another server may have answered, or none
    /// that works (V10-3).
    pub fn is_answer(&self) -> bool {
        self.refused.is_some() || self.older.is_some() || (self.chose_tls12 && self.wants_client_certificate)
    }
}

impl From<String> for Failure {
    fn from(why: String) -> Self {
        Failure { why, ..Default::default() }
    }
}

impl From<&str> for Failure {
    fn from(why: &str) -> Self {
        why.to_string().into()
    }
}

/// Whether `e` is the server's refusal of the offered version or groups
/// (RFC 8446 sections 4.1.1 and 4.2.1), given that it has chosen neither yet.
fn refusal(e: &rustls::Error) -> Option<Refusal> {
    match e {
        rustls::Error::AlertReceived(AlertDescription::ProtocolVersion) => Some(Refusal::Version),
        rustls::Error::AlertReceived(AlertDescription::HandshakeFailure | AlertDescription::InsufficientSecurity) => {
            Some(Refusal::NoCommonParameters)
        }
        _ => None,
    }
}

/// Whether `e` is what servers send to a client that has no certificate for
/// them. In TLS 1.2 there is no alert of its own for that.
fn wants_certificate(e: &rustls::Error) -> bool {
    use AlertDescription as A;
    let rustls::Error::AlertReceived(alert) = e else { return false };
    matches!(
        alert,
        A::HandshakeFailure
            | A::NoCertificate
            | A::BadCertificate
            | A::UnsupportedCertificate
            | A::CertificateUnknown
            | A::CertificateRequired
            | A::UnknownCA
            | A::AccessDenied
    )
}

/// The version older than the offered `versions` that the server chose, if
/// that is why rustls gave up with `e`. `start` is the start of its reply. A
/// ServerHello for TLS 1.3 names TLS 1.2 there too, so for 1.2 the error
/// decides.
fn older(e: &rustls::Error, start: &[u8]) -> Option<Older> {
    let tls12 = matches!(e, rustls::Error::PeerIncompatible(PeerIncompatible::ServerTlsVersionIsDisabledByOurConfig));
    legacy::older_version(start).filter(|o| o.version < 0x0303 || tls12)
}

/// The reason a handshake failed, for text.
fn reason(e: &io::Error) -> String {
    use io::ErrorKind::{TimedOut, UnexpectedEof, WouldBlock};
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

/// A stream that keeps the start of what the server sent.
struct Start<S> {
    s: S,
    start: Vec<u8>,
}

impl<S: Read> Read for Start<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.s.read(buf)?;
        let room = legacy::REPLY_START.saturating_sub(self.start.len());
        self.start.extend(&buf[..n.min(room)]);
        Ok(n)
    }
}

impl<S: Write> Write for Start<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.s.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.s.flush()
    }
}

/// Complete one handshake over a fresh connection from `connect`.
pub fn handshake(
    host: &str,
    connect: &mut dyn FnMut() -> io::Result<TcpStream>,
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
    let mut sock = connect().map_err(Unreachable)?;
    let mut conn = match ClientConnection::new(cfg, name) {
        Ok(c) => c,
        Err(e) => return Ok(Err(e.to_string().into())),
    };
    // The whole handshake within one timeout, not one timeout per read
    // (AQ-07).
    let until = crate::legacy::deadline(&sock);
    let mut io = Start { s: crate::legacy::ByDeadline { s: &mut sock, until }, start: Vec::new() };
    while conn.is_handshaking() {
        if let Err(e) = conn.complete_io(&mut io) {
            let tls = e.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>());
            // After its ServerHello an alert is about something else.
            let open = tls.filter(|_| conn.protocol_version().is_none());
            let older = open.and_then(|e| older(e, &io.start));
            let mut seen = evidence(&seen);
            return Ok(Err(Failure {
                why: older.as_ref().map_or_else(|| reason(&e), |o| format!("the server chose {}, which was not offered", o.label())),
                refused: open.and_then(refusal),
                older,
                chose_tls12: conn.protocol_version() == Some(ProtocolVersion::TLSv1_2),
                wants_client_certificate: seen.asked && seen.signed && tls.is_some_and(wants_certificate),
                chain: std::mem::take(&mut seen.chain),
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

/// Probe one endpoint. `Err` means that the first connection to it could not
/// be made, so it could not be reached at all. A later one that is not made
/// (a limit on connections, a restart, the end of the time budget) leaves its
/// question open and takes nothing back of what was seen before (U6b-1).
pub fn probe(host: &str, connect: &mut dyn FnMut() -> io::Result<TcpStream>) -> Result<TlsObservation, Unreachable> {
    use rustls::version::{TLS12, TLS13};
    let mut obs = TlsObservation::default();
    let mut presented: Vec<Presented> = Vec::new();
    let mut keep = |r: &Result<Handshake, Failure>| {
        let (chain, unverified) = match r {
            Ok(hs) => (&hs.chain, None),
            Err(f) => (&f.chain, Some(f.why.clone())),
        };
        match presented.iter_mut().find(|p| p.chain == *chain) {
            _ if chain.is_empty() => {}
            // One completed handshake shows that the server holds the key.
            Some(p) if unverified.is_none() => p.unverified = None,
            Some(_) => {}
            None => presented.push(Presented { chain: chain.clone(), unverified }),
        }
    };
    let later = |r: Result<Result<Handshake, Failure>, Unreachable>| r.unwrap_or_else(|e| Err(legacy::no_connection(&e.0).into()));
    let mut groups = Vec::new();
    for (i, g) in probe_groups().into_iter().enumerate() {
        let r = handshake(host, connect, vec![g], &[&TLS13]);
        let r = if i == 0 { r? } else { later(r) };
        keep(&r);
        groups.push((group_name(g), r));
    }
    let modern = later(handshake(host, connect, modern_client_groups(), &[&TLS13, &TLS12]));
    keep(&modern);
    // "Nothing offered fits" is about the group only if the server takes
    // some group in TLS 1.3, or does not use TLS 1.3 at all (U6-r2-6).
    let about_the_group = groups.iter().map(|(_, r)| r).chain([&modern]).any(|r| r.as_ref().map_or_else(|f| f.chose_tls12, |_| true));
    obs.groups = groups
        .into_iter()
        .map(|(g, r)| {
            let verdict = match r {
                Ok(hs) => Verdict::Accepted { cipher: hs.suite.unwrap_or_default() },
                Err(Failure { older: Some(o), .. }) => Verdict::Older(o),
                Err(f) => match f.refused {
                    Some(Refusal::Version) => Verdict::NotAccepted(f.why),
                    Some(Refusal::NoCommonParameters) if about_the_group => Verdict::NotAccepted(f.why),
                    Some(Refusal::NoCommonParameters) => {
                        Verdict::Unknown(format!("{}, for every group alike, so the reason may be another than the group", f.why))
                    }
                    None => Verdict::Unknown(f.why),
                },
            };
            (g, verdict)
        })
        .collect();
    if let Some(first) = modern.as_ref().ok().and_then(|hs| presented.iter().position(|p| p.chain == hs.chain)) {
        presented[..=first].rotate_right(1);
    }
    // What was proven before what was not: a certificate in both is proven.
    presented.sort_by_key(|p| p.unverified.is_some());
    obs.presented = presented;
    obs.modern = Some(modern);
    obs.tls12 = Some(match connect() {
        Ok(sock) => crate::tls12::check(host, sock),
        Err(e) => Verdict::Unknown(legacy::no_connection(&e)),
    });
    Ok(obs)
}

#[cfg(test)]
mod deadline_tests {
    use super::*;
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
