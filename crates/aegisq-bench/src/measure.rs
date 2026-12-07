//! `aegisq bench sizes`: key, ciphertext and signature sizes, and the bytes a
//! TLS 1.3 handshake takes with each key-exchange group.
//!
//! Three parts, all deterministic (no timing, so the same build gives the
//! same report on every run):
//!
//! * the published sizes from [`aegisq_core::sizes`];
//! * a cross-check of that table against the lengths the providers really
//!   output: aws-lc-rs through its public API, and any [`Provider`] (the
//!   RustCrypto one, or a test double) through the trait with fixed inputs.
//!   A length that differs, or an operation the provider refuses, fails; an
//!   operation the provider cannot run is skipped with its reason;
//! * the bytes of a rustls TLS 1.3 handshake per group, counted by a
//!   [`Counting`] wrapper around in-memory pipes. Nothing touches the
//!   network.
//!
//! The results are capacity-planning data (MTU, certificate and handshake
//! budgets, storage), not a security property. Every key generated here is
//! a throwaway that lives only in memory for the duration of one
//! measurement; only lengths are reported.

use crate::kat::Verdict;
use crate::provider::{Answer, DsaInterface, DsaParam, KemParam, Provider, SignInput, SlhInterface, SlhParam, SlhSignInput};
use crate::providers::{aws_lc::AwsLc, rustcrypto::RustCrypto};
use aegisq_core::sizes::{self, ParamSizes};
use aws_lc_rs::encoding::AsRawBytes;
use aws_lc_rs::{kem, signature as awssig};
use rustls::client::Resumption;
use rustls::crypto::aws_lc_rs::kx_group;
use rustls::crypto::{aws_lc_rs as rustls_aws, CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::version::TLS13;
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
use schemars::JsonSchema;
use serde::Serialize;
use std::collections::VecDeque;
use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::sync::Arc;

/// The label every report carries.
pub const NOTE: &str = "capacity-planning data, not a security property: sizes say how many bytes keys, ciphertexts, signatures and \
handshakes take, not whether an algorithm, provider or configuration is secure";

/// What a size check measures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Quantity {
    PublicKey,
    SecretKey,
    Ciphertext,
    SharedSecret,
    Signature,
}

impl Quantity {
    pub const ALL: [Quantity; 5] =
        [Quantity::PublicKey, Quantity::SecretKey, Quantity::Ciphertext, Quantity::SharedSecret, Quantity::Signature];

    /// The published size of this quantity, if the parameter set has one.
    pub fn published(self, p: &ParamSizes) -> Option<usize> {
        match self {
            Quantity::PublicKey => Some(p.public_key),
            Quantity::SecretKey => Some(p.secret_key),
            Quantity::Ciphertext => p.ciphertext,
            Quantity::SharedSecret => p.shared_secret,
            Quantity::Signature => p.signature,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Quantity::PublicKey => "public key",
            Quantity::SecretKey => "secret key",
            Quantity::Ciphertext => "ciphertext",
            Quantity::SharedSecret => "shared secret",
            Quantity::Signature => "signature",
        }
    }
}

/// One provider output length compared with the published table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct LengthCheck {
    pub provider: String,
    pub parameter_set: &'static str,
    pub quantity: Quantity,
    pub published: usize,
    /// The provider's output length, when it produced one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub measured: Option<usize>,
    #[serde(flatten)]
    pub verdict: Verdict,
}

/// The outcome of one provider operation, reduced to output lengths.
enum Lengths {
    Got(Vec<usize>),
    Failed(String),
    Skipped(String),
}

impl Lengths {
    fn of<T>(a: Answer<T>, lens: impl FnOnce(&T) -> Vec<usize>) -> (Self, Option<T>) {
        match a {
            Answer::Value(v) => (Lengths::Got(lens(&v)), Some(v)),
            Answer::Rejected(e) => (Lengths::Failed(format!("the provider refused: {e}")), None),
            Answer::Unsupported(why) => (Lengths::Skipped(why.into_owned()), None),
            Answer::Failed(e) => (Lengths::Failed(format!("the provider failed: {e}")), None),
        }
    }

    fn from_result<E: std::fmt::Display>(r: Result<Vec<usize>, E>) -> Self {
        match r {
            Ok(v) => Lengths::Got(v),
            Err(e) => Lengths::Failed(format!("the provider refused: {e}")),
        }
    }
}

struct Recorder<'a> {
    provider: &'a str,
    out: Vec<LengthCheck>,
}

impl Recorder<'_> {
    /// Record one row per quantity; `got` holds their lengths in order.
    fn record(&mut self, p: &'static ParamSizes, quantities: &[Quantity], got: &Lengths) {
        for (i, q) in quantities.iter().enumerate() {
            let published = q.published(p).expect("quantity belongs to the parameter set");
            let (measured, verdict) = match got {
                Lengths::Got(v) => match v.get(i) {
                    Some(&n) if n == published => (Some(n), Verdict::Pass),
                    Some(&n) => (Some(n), Verdict::Fail(format!("{} is {n} bytes, the standard says {published}", q.label()))),
                    None => (None, Verdict::Fail(format!("no {} was returned", q.label()))),
                },
                Lengths::Failed(e) => (None, Verdict::Fail(e.clone())),
                Lengths::Skipped(why) => (None, Verdict::Skip(why.clone())),
            };
            self.out.push(LengthCheck {
                provider: self.provider.to_string(),
                parameter_set: p.name,
                quantity: *q,
                published,
                measured,
                verdict,
            });
        }
    }
}

fn table(name: &str) -> &'static ParamSizes {
    sizes::lookup(name).unwrap_or_else(|| panic!("{name} is missing from aegisq_core::sizes"))
}

const KEM_PARAMS: [(KemParam, &str); 3] =
    [(KemParam::MlKem512, "ML-KEM-512"), (KemParam::MlKem768, "ML-KEM-768"), (KemParam::MlKem1024, "ML-KEM-1024")];
const DSA_PARAMS: [(DsaParam, &str); 3] =
    [(DsaParam::MlDsa44, "ML-DSA-44"), (DsaParam::MlDsa65, "ML-DSA-65"), (DsaParam::MlDsa87, "ML-DSA-87")];
const KEYS: [Quantity; 2] = [Quantity::PublicKey, Quantity::SecretKey];
const ENCAPS: [Quantity; 2] = [Quantity::Ciphertext, Quantity::SharedSecret];
const MESSAGE: &[u8] = b"AegisQ bench sizes";

/// What a dependent operation reports when the key it needs is missing.
fn no_key(keygen: &Lengths) -> Lengths {
    match keygen {
        Lengths::Skipped(why) => Lengths::Skipped(why.clone()),
        _ => Lengths::Failed("no key to use: key generation failed".into()),
    }
}

/// Cross-check a provider through the [`Provider`] trait, with fixed,
/// public inputs (seeds of repeated bytes; deterministic signing).
pub fn check_provider(p: &dyn Provider) -> Vec<LengthCheck> {
    let mut r = Recorder { provider: p.name(), out: Vec::new() };
    for (param, name) in KEM_PARAMS {
        let (keys, kp) = Lengths::of(p.ml_kem_keygen(param, &[1; 32], &[2; 32]), |(ek, dk)| vec![ek.len(), dk.len()]);
        let enc = match kp {
            Some((ek, _)) => Lengths::of(p.ml_kem_encaps(param, &ek, &[3; 32]), |(c, k)| vec![c.len(), k.len()]).0,
            None => no_key(&keys),
        };
        r.record(table(name), &KEYS, &keys);
        r.record(table(name), &ENCAPS, &enc);
    }
    for (param, name) in DSA_PARAMS {
        let (keys, kp) = Lengths::of(p.ml_dsa_keygen(param, &[4; 32]), |(pk, sk)| vec![pk.len(), sk.len()]);
        let sig = match kp {
            Some((_, sk)) => {
                let input =
                    SignInput { sk: &sk, interface: DsaInterface::External, message: MESSAGE, context: &[], rnd: None, pre_hash: None };
                Lengths::of(p.ml_dsa_sign(param, &input), |s| vec![s.len()]).0
            }
            None => no_key(&keys),
        };
        r.record(table(name), &KEYS, &keys);
        r.record(table(name), &[Quantity::Signature], &sig);
    }
    // SLH-DSA signing with the small ('s') parameter sets takes seconds, so
    // the parameter sets run on their own threads; rows keep table order.
    let slh: Vec<(Lengths, Lengths)> = std::thread::scope(|scope| {
        let jobs: Vec<_> = SlhParam::ALL.map(|param| scope.spawn(move || slh_lengths(p, param))).into();
        let panicked = || Lengths::Failed("the provider panicked".into());
        jobs.into_iter().map(|j| j.join().unwrap_or_else(|_| (panicked(), panicked()))).collect()
    });
    for (param, (keys, sig)) in SlhParam::ALL.into_iter().zip(slh) {
        let t = table(param.name());
        r.record(t, &KEYS, &keys);
        r.record(t, &[Quantity::Signature], &sig);
    }
    r.out
}

/// SLH-DSA key and signature lengths for one parameter set.
fn slh_lengths(p: &dyn Provider, param: SlhParam) -> (Lengths, Lengths) {
    let n = table(param.name()).public_key / 2;
    let (keys, kp) = Lengths::of(p.slh_dsa_keygen(param, &vec![5; n], &vec![6; n], &vec![7; n]), |(pk, sk)| vec![pk.len(), sk.len()]);
    let sig = match kp {
        Some((_, sk)) => {
            let input =
                SlhSignInput { sk: &sk, interface: SlhInterface::External, message: MESSAGE, context: &[], addrnd: None, pre_hash: None };
            Lengths::of(p.slh_dsa_sign(param, &input), |s| vec![s.len()]).0
        }
        None => no_key(&keys),
    };
    (keys, sig)
}

/// Cross-check aws-lc-rs through its own public API. Its key generation
/// and encapsulation draw their own randomness, which the trait's
/// deterministic interface cannot express; lengths do not depend on it.
/// SLH-DSA goes through the trait, which reports it as not exposed.
pub fn check_aws_lc() -> Vec<LengthCheck> {
    let mut r = Recorder { provider: AwsLc.name(), out: Vec::new() };
    for (alg, name) in [(&kem::ML_KEM_512, "ML-KEM-512"), (&kem::ML_KEM_768, "ML-KEM-768"), (&kem::ML_KEM_1024, "ML-KEM-1024")] {
        let dk = kem::DecapsulationKey::generate(alg);
        let keys = Lengths::from_result(dk.as_ref().map_err(|e| e.to_string()).and_then(|dk| {
            let ek = dk.encapsulation_key().map_err(|e| e.to_string())?;
            let ek = ek.key_bytes().map_err(|e| e.to_string())?;
            let dkb = dk.key_bytes().map_err(|e| e.to_string())?;
            Ok::<_, String>(vec![ek.as_ref().len(), dkb.as_ref().len()])
        }));
        let enc = match &dk {
            Ok(dk) => Lengths::from_result(
                dk.encapsulation_key().and_then(|ek| ek.encapsulate()).map(|(c, k)| vec![c.as_ref().len(), k.as_ref().len()]),
            ),
            Err(_) => no_key(&keys),
        };
        r.record(table(name), &KEYS, &keys);
        r.record(table(name), &ENCAPS, &enc);
    }
    for (alg, name) in
        [(&awssig::ML_DSA_44_SIGNING, "ML-DSA-44"), (&awssig::ML_DSA_65_SIGNING, "ML-DSA-65"), (&awssig::ML_DSA_87_SIGNING, "ML-DSA-87")]
    {
        let kp = awssig::PqdsaKeyPair::generate(alg);
        let keys = Lengths::from_result(kp.as_ref().map_err(|e| e.to_string()).and_then(|kp| {
            let sk = kp.private_key().as_raw_bytes().map_err(|e| e.to_string())?;
            Ok::<_, String>(vec![awssig::KeyPair::public_key(kp).as_ref().len(), sk.as_ref().len()])
        }));
        let sig = match &kp {
            Ok(kp) => {
                // Larger than any ML-DSA signature; the returned length is
                // what counts.
                let mut buf = vec![0u8; 8192];
                Lengths::from_result(kp.sign(MESSAGE, &mut buf).map(|n| vec![n]))
            }
            Err(_) => no_key(&keys),
        };
        r.record(table(name), &KEYS, &keys);
        r.record(table(name), &[Quantity::Signature], &sig);
    }
    let mut out = r.out;
    out.extend(check_provider(&AwsLc).into_iter().filter(|c| c.parameter_set.starts_with("SLH-DSA-")));
    out
}

/// Every built-in provider's cross-check: aws-lc-rs, then RustCrypto.
pub fn provider_checks() -> Vec<LengthCheck> {
    let mut out = check_aws_lc();
    out.extend(check_provider(&RustCrypto));
    out
}

/// A `Read + Write` wrapper that counts the bytes passing through it.
#[derive(Debug, Default)]
pub struct Counting<T> {
    inner: T,
    read: usize,
    written: usize,
}

impl<T> Counting<T> {
    pub fn new(inner: T) -> Self {
        Counting { inner, read: 0, written: 0 }
    }
    /// Bytes read out of the wrapper so far.
    pub fn read(&self) -> usize {
        self.read
    }
    /// Bytes written into the wrapper so far.
    pub fn written(&self) -> usize {
        self.written
    }
    pub fn get_ref(&self) -> &T {
        &self.inner
    }
}

impl<T: Read> Read for Counting<T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.read += n;
        Ok(n)
    }
}

impl<T: Write> Write for Counting<T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.written += n;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// The TLS 1.3 key-exchange groups measured, with the sizes of their client
/// and server key shares: 32 bytes per X25519 share, 65 per uncompressed
/// P-256 point, and the ML-KEM encapsulation key and ciphertext from the
/// table (draft-ietf-tls-ecdhe-mlkem and draft-ietf-tls-mlkem).
pub fn groups() -> Vec<(&'static dyn SupportedKxGroup, usize, usize)> {
    let k768 = table("ML-KEM-768");
    let k1024 = table("ML-KEM-1024");
    let (ek, ct) = (k768.public_key, k768.ciphertext.unwrap_or_default());
    vec![
        (kx_group::X25519, 32, 32),
        (kx_group::SECP256R1, 65, 65),
        (kx_group::X25519MLKEM768, ek + 32, ct + 32),
        (kx_group::SECP256R1MLKEM768, 65 + ek, 65 + ct),
        (kx_group::MLKEM768, ek, ct),
        (kx_group::MLKEM1024, k1024.public_key, k1024.ciphertext.unwrap_or_default()),
    ]
}

/// Byte counts of one handshake. Hello sizes are whole TLS records,
/// including the 5-byte record header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct HandshakeSizes {
    /// The group both sides report as negotiated.
    pub negotiated: String,
    /// Expected key-share sizes for the group (see [`groups`]).
    pub client_key_share: usize,
    pub server_key_share: usize,
    pub client_hello: usize,
    pub server_hello: usize,
    /// Every byte the client sent until the handshake completed.
    pub client_to_server: usize,
    /// Every byte the server sent until the handshake completed.
    pub server_to_client: usize,
    pub total: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct HandshakeResult {
    pub group: String,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub sizes: Option<HandshakeSizes>,
    #[serde(flatten)]
    pub verdict: Verdict,
}

/// How the handshakes are set up; printed with the results.
pub const HANDSHAKE_SETUP: &str = "rustls (aws-lc-rs) client and server over in-memory pipes; TLS 1.3 only; each side offers only the \
measured group; server name 'localhost'; one self-signed Ed25519 certificate generated per run; no client authentication, \
resumption, session tickets, ALPN or early data. Real deployments differ in certificate chains, extensions and record splitting";

/// A throwaway Ed25519 certificate and key for the loopback server, with a
/// fixed serial number so that its size, and so the handshake byte counts,
/// do not change between runs. The key stays in memory and is dropped
/// after the measurement.
fn server_identity() -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), String> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).map_err(|e| format!("certificate key: {e}"))?;
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).map_err(|e| e.to_string())?;
    params.serial_number = Some(rcgen::SerialNumber::from(1u64));
    let cert = params.self_signed(&key).map_err(|e| format!("certificate: {e}"))?;
    Ok((cert.der().clone(), PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()))))
}

const CONTENT_HANDSHAKE: u8 = 22;
const CLIENT_HELLO: u8 = 1;
const SERVER_HELLO: u8 = 2;
/// The ServerHello random that marks a HelloRetryRequest (RFC 8446 §4.1.3).
const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb,
    0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// The size of the first TLS record in `buf`, which must be a plaintext
/// handshake record holding exactly one message of type `msg`.
fn first_record(buf: &VecDeque<u8>, msg: u8, what: &str) -> Result<usize, String> {
    let b: Vec<u8> = buf.iter().take(5 + 4 + 2 + 32).copied().collect();
    if b.len() < 9 || b[0] != CONTENT_HANDSHAKE || b[5] != msg {
        return Err(format!("the first record is not a {what}"));
    }
    let record = usize::from(u16::from_be_bytes([b[3], b[4]]));
    let message = (usize::from(b[6]) << 16) | (usize::from(b[7]) << 8) | usize::from(b[8]);
    if buf.len() < 5 + record || message + 4 != record {
        return Err(format!("the {what} record does not hold exactly one {what}"));
    }
    if msg == SERVER_HELLO && b.get(11..43) == Some(&HRR_RANDOM[..]) {
        return Err("the server sent a HelloRetryRequest".into());
    }
    Ok(5 + record)
}

/// Move everything one side wants to send into its pipe.
fn flush(conn: &mut rustls::Connection, pipe: &mut Counting<VecDeque<u8>>) -> Result<(), String> {
    while conn.wants_write() {
        conn.write_tls(pipe).map_err(|e| format!("write: {e}"))?;
    }
    Ok(())
}

/// Deliver everything in a pipe to the receiving side.
fn deliver(pipe: &mut Counting<VecDeque<u8>>, conn: &mut rustls::Connection) -> Result<(), String> {
    while !pipe.get_ref().is_empty() {
        conn.read_tls(pipe).map_err(|e| format!("read: {e}"))?;
        conn.process_new_packets().map_err(|e| format!("TLS error: {e}"))?;
    }
    Ok(())
}

fn provider(g: &'static dyn SupportedKxGroup) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider { kx_groups: vec![g], ..rustls_aws::default_provider() })
}

/// A group's IANA name, e.g. `X25519MLKEM768`, as `aegisq probe` reports it
/// (rustls spells one of them differently).
pub fn group_name(g: &dyn SupportedKxGroup) -> String {
    match format!("{:?}", g.name()).as_str() {
        "secp256r1MLKEM768" => "SecP256r1MLKEM768".into(),
        other => other.to_string(),
    }
}

/// Run one TLS 1.3 handshake offering only `g` and count its bytes.
pub fn measure_handshake(g: &'static dyn SupportedKxGroup, client_share: usize, server_share: usize) -> Result<HandshakeSizes, String> {
    let (cert, key) = server_identity()?;
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone()).map_err(|e| format!("trust anchor: {e}"))?;
    let mut ccfg = ClientConfig::builder_with_provider(provider(g))
        .with_protocol_versions(&[&TLS13])
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    ccfg.resumption = Resumption::disabled();
    let mut scfg = ServerConfig::builder_with_provider(provider(g))
        .with_protocol_versions(&[&TLS13])
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .map_err(|e| format!("server certificate: {e}"))?;
    scfg.send_tls13_tickets = 0;
    let name = ServerName::try_from("localhost").map_err(|e| e.to_string())?;
    let mut client: rustls::Connection = ClientConnection::new(Arc::new(ccfg), name).map_err(|e| e.to_string())?.into();
    let mut server: rustls::Connection = ServerConnection::new(Arc::new(scfg)).map_err(|e| e.to_string())?.into();
    let (mut c2s, mut s2c) = (Counting::new(VecDeque::new()), Counting::new(VecDeque::new()));

    flush(&mut client, &mut c2s)?;
    let client_hello = first_record(c2s.get_ref(), CLIENT_HELLO, "ClientHello")?;
    if c2s.written() != client_hello {
        return Err("the client's first flight is more than its ClientHello".into());
    }
    deliver(&mut c2s, &mut server)?;
    flush(&mut server, &mut s2c)?;
    let server_hello = first_record(s2c.get_ref(), SERVER_HELLO, "ServerHello")?;
    // A handshake takes a few flights; the bound only stops a loop that
    // makes no progress.
    for _ in 0..8 {
        if !client.is_handshaking() && !server.is_handshaking() && !client.wants_write() && !server.wants_write() {
            break;
        }
        deliver(&mut s2c, &mut client)?;
        flush(&mut client, &mut c2s)?;
        deliver(&mut c2s, &mut server)?;
        flush(&mut server, &mut s2c)?;
    }
    deliver(&mut s2c, &mut client)?;
    if client.is_handshaking() || server.is_handshaking() {
        return Err("the handshake did not complete".into());
    }
    let wanted = group_name(g);
    for (side, conn) in [("client", &client), ("server", &server)] {
        let got = conn.negotiated_key_exchange_group().map(group_name).unwrap_or_else(|| "none".into());
        if got != wanted {
            return Err(format!("the {side} negotiated {got}, not {wanted}"));
        }
    }
    if c2s.read() != c2s.written() || s2c.read() != s2c.written() {
        return Err("bytes were left undelivered".into());
    }
    Ok(HandshakeSizes {
        negotiated: wanted,
        client_key_share: client_share,
        server_key_share: server_share,
        client_hello,
        server_hello,
        client_to_server: c2s.written(),
        server_to_client: s2c.written(),
        total: c2s.written() + s2c.written(),
    })
}

/// One handshake per group in [`groups`].
pub fn handshakes() -> Vec<HandshakeResult> {
    groups()
        .into_iter()
        .map(|(g, cs, ss)| {
            let (sizes, verdict) = match measure_handshake(g, cs, ss) {
                Ok(s) => (Some(s), Verdict::Pass),
                Err(e) => (None, Verdict::Fail(e)),
            };
            HandshakeResult { group: group_name(g), sizes, verdict }
        })
        .collect()
}

/// Counts over a whole sizes report.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, JsonSchema)]
#[schemars(rename = "SizesTotals")]
pub struct Totals {
    pub pass: usize,
    pub fail: usize,
    pub skip: usize,
}

/// The JSON document of `aegisq bench sizes --format json`, as written by
/// [`SizesReport::to_json`] and described by `schemas/aegisq-bench.v1.schema.json`.
#[derive(Debug, Serialize, JsonSchema)]
pub struct SizesDocument<'a> {
    #[schemars(extend("const" = "aegisq-bench-sizes/1"))]
    pub format: &'static str,
    #[schemars(description = "Major version of the format: \"1\", shared with AegisQ's other native JSON formats.")]
    #[schemars(extend("const" = "1"))]
    pub schema_version: &'static str,
    /// Always [`NOTE`]: the data is for capacity planning, not a security property.
    pub note: &'static str,
    pub parameter_sets: Vec<PublishedSizes>,
    pub provider_checks: &'a [LengthCheck],
    pub handshake: Handshakes<'a>,
    pub totals: Totals,
}

impl SizesDocument<'_> {
    pub const FORMAT: &'static str = "aegisq-bench-sizes/1";
}

/// One parameter set's published sizes in bytes. Sizes a scheme does not
/// have are null.
#[derive(Debug, Serialize, JsonSchema)]
pub struct PublishedSizes {
    pub name: &'static str,
    pub scheme: sizes::Scheme,
    /// The standard that defines the scheme, e.g. `FIPS 203`.
    pub standard: &'static str,
    pub public_key: usize,
    pub secret_key: usize,
    pub ciphertext: Option<usize>,
    pub shared_secret: Option<usize>,
    pub signature: Option<usize>,
}

impl PublishedSizes {
    fn of(p: &ParamSizes) -> Self {
        PublishedSizes {
            name: p.name,
            scheme: p.scheme,
            standard: p.scheme.standard(),
            public_key: p.public_key,
            secret_key: p.secret_key,
            ciphertext: p.ciphertext,
            shared_secret: p.shared_secret,
            signature: p.signature,
        }
    }
}

/// The handshake measurements and how they were set up.
#[derive(Debug, Serialize, JsonSchema)]
pub struct Handshakes<'a> {
    /// Always [`HANDSHAKE_SETUP`].
    pub setup: &'static str,
    pub results: &'a [HandshakeResult],
}

#[derive(Debug, Clone)]
pub struct SizesReport {
    pub provider_checks: Vec<LengthCheck>,
    pub handshakes: Vec<HandshakeResult>,
}

/// Measure everything: the provider cross-checks and the handshakes.
pub fn run() -> SizesReport {
    SizesReport { provider_checks: provider_checks(), handshakes: handshakes() }
}

impl SizesReport {
    fn verdicts(&self) -> impl Iterator<Item = &Verdict> {
        self.provider_checks.iter().map(|c| &c.verdict).chain(self.handshakes.iter().map(|h| &h.verdict))
    }

    /// Provider checks and handshakes that agreed, failed or were skipped.
    pub fn totals(&self) -> Totals {
        let mut t = Totals::default();
        for v in self.verdicts() {
            match v {
                Verdict::Pass => t.pass += 1,
                Verdict::Fail(_) => t.fail += 1,
                Verdict::Skip(_) => t.skip += 1,
            }
        }
        t
    }

    /// The machine-readable report. `schema_version` is the major version
    /// shared with AegisQ's other native JSON formats.
    pub fn to_json(&self) -> String {
        let doc = SizesDocument {
            format: SizesDocument::FORMAT,
            schema_version: "1",
            note: NOTE,
            parameter_sets: sizes::all().map(PublishedSizes::of).collect(),
            provider_checks: &self.provider_checks,
            handshake: Handshakes { setup: HANDSHAKE_SETUP, results: &self.handshakes },
            totals: self.totals(),
        };
        crate::schema::to_pretty_json(&doc)
    }
}

fn opt(n: Option<usize>) -> String {
    n.map_or_else(|| "-".to_string(), |n| n.to_string())
}

/// The plain-text report.
pub fn render_text(r: &SizesReport) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "AegisQ Bench: post-quantum sizes and TLS 1.3 handshake bytes\n");
    let _ = writeln!(o, "  Note: {NOTE}.\n");
    let _ = writeln!(o, "  Published sizes, in bytes (FIPS 203 Table 3, FIPS 204 Table 2, FIPS 205 Table 2):\n");
    let _ = writeln!(
        o,
        "  {:<20} {:<9} {:>10} {:>10} {:>10} {:>7} {:>9}",
        "PARAMETER SET", "STANDARD", "PUBLIC KEY", "SECRET KEY", "CIPHERTEXT", "SECRET", "SIGNATURE"
    );
    for p in sizes::all() {
        let _ = writeln!(
            o,
            "  {:<20} {:<9} {:>10} {:>10} {:>10} {:>7} {:>9}",
            p.name,
            p.scheme.standard(),
            p.public_key,
            p.secret_key,
            opt(p.ciphertext),
            opt(p.shared_secret),
            opt(p.signature)
        );
    }

    let _ = writeln!(o, "\n  Provider output lengths against the table:\n");
    let _ = writeln!(o, "  {:<11} {:<20} {:>5} {:>5} {:>5}", "PROVIDER", "PARAMETER SET", "AGREE", "DIFF", "SKIP");
    let mut rows: Vec<(&str, &str, Totals)> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    for c in &r.provider_checks {
        let i = match rows.iter().position(|(p, s, _)| *p == c.provider && *s == c.parameter_set) {
            Some(i) => i,
            None => {
                rows.push((&c.provider, c.parameter_set, Totals::default()));
                rows.len() - 1
            }
        };
        let t = &mut rows[i].2;
        match &c.verdict {
            Verdict::Pass => t.pass += 1,
            Verdict::Fail(d) => {
                t.fail += 1;
                notes.push(format!("    FAIL {} {} {}: {d}", c.provider, c.parameter_set, c.quantity.label()));
            }
            Verdict::Skip(why) => {
                t.skip += 1;
                let line = format!("    skipped {}: {why}", c.provider);
                if !notes.contains(&line) {
                    notes.push(line);
                }
            }
        }
    }
    for (p, s, t) in rows {
        let _ = writeln!(o, "  {p:<11} {s:<20} {:>5} {:>5} {:>5}", t.pass, t.fail, t.skip);
    }
    if !notes.is_empty() {
        let _ = writeln!(o);
        for n in notes {
            let _ = writeln!(o, "{n}");
        }
    }

    let _ = writeln!(o, "\n  TLS 1.3 handshake bytes, whole records (hellos include the 5-byte record header):\n");
    let _ = writeln!(
        o,
        "  {:<18} {:>12} {:>12} {:>11} {:>11} {:>8} {:>8} {:>6}",
        "GROUP", "CLIENT SHARE", "SERVER SHARE", "CLIENTHELLO", "SERVERHELLO", "C->S", "S->C", "TOTAL"
    );
    for h in &r.handshakes {
        match (&h.sizes, &h.verdict) {
            (Some(s), _) => {
                let _ = writeln!(
                    o,
                    "  {:<18} {:>12} {:>12} {:>11} {:>11} {:>8} {:>8} {:>6}",
                    h.group,
                    s.client_key_share,
                    s.server_key_share,
                    s.client_hello,
                    s.server_hello,
                    s.client_to_server,
                    s.server_to_client,
                    s.total
                );
            }
            (None, Verdict::Fail(e)) => {
                let _ = writeln!(o, "  {:<18} FAIL: {e}", h.group);
            }
            (None, _) => {
                let _ = writeln!(o, "  {:<18} not measured", h.group);
            }
        }
    }
    let _ = writeln!(o, "\n  Setup: {HANDSHAKE_SETUP}.");
    let t = r.totals();
    let _ = writeln!(o, "\n  {} agreed or completed, {} failed, {} skipped", t.pass, t.fail, t.skip);
    o
}
