//! TLS 1.0/1.1 acceptance detection.
//!
//! rustls cannot speak TLS 1.0 or 1.1, so this check does not use it. For each
//! of TLS 1.0 and then TLS 1.1 the probe opens one connection, sends one fixed
//! ClientHello and reads the start of the server's answer: from a ServerHello
//! the version and cipher suite it chose and, when it accepts, the
//! certificates that follow, which these versions send in the clear. Then it
//! closes the connection. The handshake is never completed:
//! the ClientHello carries no key share (TLS 1.0/1.1 has none), the probe
//! sends nothing after it, and nothing is decrypted or verified. A server that
//! answers with a ServerHello for the offered version accepts that version.
//!
//! The ClientHello ([`client_hello`]) is the same bytes on every run, apart
//! from the client version and the server name:
//!
//! | Field | Value |
//! |---|---|
//! | record | handshake (22), record version TLS 1.0 (0x0301) |
//! | client_version | 0x0301 (TLS 1.0) or 0x0302 (TLS 1.1) |
//! | random | the 32 ASCII bytes `aegisq probe: TLS 1.0/1.1 check!` |
//! | session ID | empty |
//! | cipher suites | [`OFFERED_SUITES`] (CBC suites with SHA-1, valid in TLS 1.0) and the renegotiation SCSV; no `TLS_FALLBACK_SCSV` |
//! | compression | null only |
//! | server_name | the target's host name; omitted for an IP address (RFC 6066 §3) |
//! | supported_groups | x25519, secp256r1, secp384r1 |
//! | ec_point_formats | uncompressed |
//! | signature_algorithms | ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256, rsa_pkcs1_sha256, ecdsa_sha1, rsa_pkcs1_sha1 |
//!
//! RFC 5246 defines `signature_algorithms` for TLS 1.2, and TLS 1.0/1.1
//! servers ignore it as an unknown extension, but current servers such as
//! rustls refuse a ClientHello without it (`handshake_failure`) before they
//! look at the version, which this check could not interpret. With it they
//! answer `protocol_version`: "not accepted".
//!
//! The reply is read with a bound: the 5-byte record header, then at most
//! [`MAX_RECORD`] bytes of record body, and only when the header announces no
//! more than that. The certificates of an accepted version are read from this
//! record and the next ones, at most [`MAX_FLIGHT`] bytes in all. Nothing
//! shows that the server holds the key of such a certificate, so it is always
//! reported as not verified. Every answer that is not a clear "accepted", "not
//! accepted" or an older version instead (an alert other than `protocol_version`, a closed or reset
//! connection, a timeout, a truncated or oversized record, anything that is
//! not TLS) is [`Verdict::Unknown`] with a reason built from fixed text and
//! numbers only, never from the server's bytes. One alert is read past: a
//! warning that the server does not know the server name (RFC 6066 §3), after
//! which the handshake goes on.
//!
//! A server that takes neither TLS 1.2 nor 1.3 and shows one kind of key here
//! is asked for the other kind, with the same ClientHello and only the suites
//! of that kind ([`crate::tls::other_key`]).
//!
//! [`crate::tls12`] sends its own fixed ClientHello and reads the reply with
//! the same code ([`Offer`]).

use crate::tls12::Kind;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, TcpStream};
use std::time::{Duration, Instant};

/// The largest record body read: 2^14 bytes, the TLS plaintext limit.
pub const MAX_RECORD: usize = 16 * 1024;

/// The most bytes read of an answer for the certificates in it, record
/// headers included. rustls takes a handshake message of 64 KiB at most.
pub const MAX_FLIGHT: usize = 128 * 1024;

/// The fixed `random` field of every ClientHello.
const RANDOM: &[u8; 32] = b"aegisq probe: TLS 1.0/1.1 check!";

/// The cipher suites offered, in order, with their IANA names.
pub const OFFERED_SUITES: &[(u16, &str)] = &[
    (0xc00a, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA"),
    (0xc009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"),
    (0xc014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"),
    (0xc013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"),
    (0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA"),
    (0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA"),
    (0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA"),
    (0x002f, "TLS_RSA_WITH_AES_128_CBC_SHA"),
    (0xc012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x000a, "TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
];

/// TLS_EMPTY_RENEGOTIATION_INFO_SCSV (RFC 5746): a signal, not a suite.
const RENEGOTIATION_SCSV: u16 = 0x00ff;

/// A legacy protocol version the probe checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version {
    Tls10,
    Tls11,
}

impl Version {
    /// Both, in the order probed.
    pub const ALL: [Version; 2] = [Version::Tls10, Version::Tls11];

    /// The protocol version on the wire.
    pub fn wire(self) -> u16 {
        match self {
            Version::Tls10 => 0x0301,
            Version::Tls11 => 0x0302,
        }
    }

    /// "TLS 1.0" or "TLS 1.1", for text.
    pub fn label(self) -> &'static str {
        match self {
            Version::Tls10 => "TLS 1.0",
            Version::Tls11 => "TLS 1.1",
        }
    }

    /// "TLSv1.0" or "TLSv1.1", as in `ProtocolInfo::weak_versions` (the same
    /// names configuration discovery uses).
    pub fn weak_name(self) -> &'static str {
        match self {
            Version::Tls10 => "TLSv1.0",
            Version::Tls11 => "TLSv1.1",
        }
    }
}

/// A fixed ClientHello and what it offers: all that differs between the TLS
/// 1.0, 1.1 and 1.2 checks.
pub(crate) struct Offer {
    /// The client version on the wire.
    pub(crate) version: u16,
    /// The version, for text.
    pub(crate) label: &'static str,
    pub(crate) random: &'static [u8; 32],
    pub(crate) suites: std::borrow::Cow<'static, [(u16, &'static str)]>,
    /// The extensions after the server name, encoded.
    pub(crate) extensions: &'static [u8],
}

/// The extensions of the TLS 1.0/1.1 ClientHello after the server name.
const EXTENSIONS: &[u8] = &[
    // supported_groups: x25519, secp256r1, secp384r1.
    0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, //
    // ec_point_formats: uncompressed.
    0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, //
    // signature_algorithms: ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256,
    // rsa_pkcs1_sha256, ecdsa_sha1, rsa_pkcs1_sha1. See the module docs.
    0x00, 0x0d, 0x00, 0x0c, 0x00, 0x0a, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x02, 0x03, 0x02, 0x01,
];

impl Version {
    pub(crate) fn offer(self) -> Offer {
        Offer { version: self.wire(), label: self.label(), random: RANDOM, suites: OFFERED_SUITES.into(), extensions: EXTENSIONS }
    }

    /// The same with only the suites that need a key of `kind`
    /// ([`crate::tls::other_key`]).
    pub(crate) fn offer_for(self, kind: Kind) -> Offer {
        let suites = OFFERED_SUITES.iter().filter(|(_, n)| Kind::of_suite(n) == kind).copied().collect();
        Offer { suites, ..self.offer() }
    }
}

/// The older version a server chose, read from its ServerHello.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Older {
    /// On the wire: SSL 3.0 (0x0300) to TLS 1.2 (0x0303).
    pub version: u16,
    /// The IANA name of the cipher suite chosen, or its number if no
    /// ClientHello of the probe offers it.
    pub cipher: String,
}

impl Older {
    fn new(version: u16, suite: u16) -> Self {
        let known = OFFERED_SUITES.iter().chain(crate::tls12::OFFERED_SUITES).find(|(id, _)| *id == suite);
        Older { version, cipher: known.map_or_else(|| format!("cipher suite 0x{suite:04x}"), |(_, n)| (*n).to_string()) }
    }

    /// "SSL 3.0" to "TLS 1.2", for text.
    pub fn label(&self) -> String {
        version_name(self.version)
    }

    /// The name in `ProtocolInfo::weak_versions`; none for TLS 1.2.
    pub fn weak_name(&self) -> Option<&'static str> {
        match self.version {
            0x0300 => Some("SSLv3"),
            0x0301 => Some(Version::Tls10.weak_name()),
            0x0302 => Some(Version::Tls11.weak_name()),
            _ => None,
        }
    }
}

/// What one ClientHello showed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The server answered with a ServerHello for the offered version, choosing
    /// `cipher` (the IANA name of an offered suite).
    Accepted { cipher: String },
    /// The server refused what was offered with an alert that says so.
    NotAccepted(String),
    /// The server chose an older version. It does not accept the one offered,
    /// and it has shown that it uses the older one.
    Older(Older),
    /// Could not tell; the reason says why.
    Unknown(String),
}

impl Verdict {
    pub fn is_accepted(&self) -> bool {
        matches!(self, Verdict::Accepted { .. })
    }
}

/// The verdicts for TLS 1.0 and TLS 1.1, in the order probed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LegacyObservation {
    pub results: Vec<(Version, Verdict)>,
    /// For each version accepted, the certificates it came with, leaf first,
    /// or why they were not read.
    pub certificates: Vec<(Version, Result<Chain, String>)>,
}

/// DER certificates as presented, leaf first.
pub type Chain = Vec<Vec<u8>>;

/// The answer to one fixed ClientHello.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Reply {
    pub(crate) verdict: Verdict,
    /// What followed the ServerHello, if the version was accepted.
    pub(crate) chain: Option<Result<Chain, String>>,
    /// The alert that was the answer, if it was one.
    pub(crate) alert: Option<u8>,
}

impl From<Verdict> for Reply {
    fn from(verdict: Verdict) -> Self {
        Reply { verdict, chain: None, alert: None }
    }
}

impl LegacyObservation {
    pub fn verdict(&self, v: Version) -> Option<&Verdict> {
        self.results.iter().find(|(x, _)| *x == v).map(|(_, r)| r)
    }

    /// The older versions chosen, with the version offered.
    pub fn older(&self) -> impl Iterator<Item = (Version, &Older)> {
        self.results.iter().filter_map(|(v, r)| match r {
            Verdict::Older(o) => Some((*v, o)),
            _ => None,
        })
    }

    /// The versions accepted, with the cipher suite each ServerHello chose.
    pub fn accepted(&self) -> impl Iterator<Item = (Version, &str)> {
        self.results.iter().filter_map(|(v, r)| match r {
            Verdict::Accepted { cipher } => Some((*v, cipher.as_str())),
            _ => None,
        })
    }
}

fn push_u16(out: &mut Vec<u8>, n: usize) {
    out.extend(u16::try_from(n).expect("a ClientHello field fits in 16 bits").to_be_bytes());
}

/// The ClientHello for `version`, as one TLS record. `host` is sent as the
/// server name unless it is an IP address. Allow-list hosts are at most 253
/// ASCII characters, so every length fits.
pub fn client_hello(version: Version, host: &str) -> Vec<u8> {
    hello(&version.offer(), host)
}

pub(crate) fn hello(offer: &Offer, host: &str) -> Vec<u8> {
    let mut ext = Vec::new();
    if host.parse::<IpAddr>().is_err() && !host.is_empty() {
        let name = host.as_bytes();
        ext.extend([0x00, 0x00]); // server_name
        push_u16(&mut ext, name.len() + 5);
        push_u16(&mut ext, name.len() + 3);
        ext.push(0x00); // host_name
        push_u16(&mut ext, name.len());
        ext.extend(name);
    }
    ext.extend(offer.extensions);

    let mut body = offer.version.to_be_bytes().to_vec();
    body.extend(offer.random);
    body.push(0); // no session ID
    push_u16(&mut body, 2 * (offer.suites.len() + 1));
    for (id, _) in offer.suites.iter() {
        body.extend(id.to_be_bytes());
    }
    body.extend(RENEGOTIATION_SCSV.to_be_bytes());
    body.extend([0x01, 0x00]); // compression: null only
    push_u16(&mut body, ext.len());
    body.extend(ext);

    let mut hs = vec![0x01]; // client_hello
    hs.extend(&u32::try_from(body.len()).expect("small").to_be_bytes()[1..]);
    hs.extend(body);

    let mut record = vec![22, 0x03, 0x01];
    push_u16(&mut record, hs.len());
    record.extend(hs);
    record
}

fn version_name(v: u16) -> String {
    match v {
        0x0300 => "SSL 3.0".into(),
        0x0301 => "TLS 1.0".into(),
        0x0302 => "TLS 1.1".into(),
        0x0303 => "TLS 1.2".into(),
        0x0304 => "TLS 1.3".into(),
        other => format!("version 0x{other:04x}"),
    }
}

fn alert_name(d: u8) -> &'static str {
    match d {
        0 => "close_notify",
        10 => "unexpected_message",
        20 => "bad_record_mac",
        22 => "record_overflow",
        40 => "handshake_failure",
        42 => "bad_certificate",
        47 => "illegal_parameter",
        50 => "decode_error",
        51 => "decrypt_error",
        70 => "protocol_version",
        71 => "insufficient_security",
        80 => "internal_error",
        86 => "inappropriate_fallback",
        90 => "user_canceled",
        109 => "missing_extension",
        110 => "unsupported_extension",
        112 => "unrecognized_name",
        _ => "unrecognised alert",
    }
}

/// Why there was no connection for a check. The probe's own errors (its time
/// budget, a proxy, STARTTLS) say what failed; the operating system's do not.
pub(crate) fn no_connection(e: &std::io::Error) -> String {
    let why = aegisq_core::finding::redact(&e.to_string());
    if e.get_ref().is_some() {
        why
    } else {
        format!("could not connect: {why}")
    }
}

fn io_reason(e: &std::io::Error) -> String {
    match e.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => "no reply within the timeout".into(),
        ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted => "the server reset the connection".into(),
        _ => format!("reading the reply failed: {}", aegisq_core::finding::redact(&e.to_string())),
    }
}

/// Fill `buf` from `r`; returns how many bytes arrived before end of stream.
fn read_up_to(r: &mut dyn Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

/// The most bytes of a reply that are read: one warning alert, the header of
/// the first record, and [`MAX_FLIGHT`] with the certificates.
pub const MAX_REPLY: usize = 7 + 5 + MAX_FLIGHT;

/// Read the server's first record from `r` and judge it, for a ClientHello
/// that offered `offered`. Reads at most [`MAX_REPLY`] bytes: if the version
/// is accepted, what follows is read up to the certificates.
pub fn read_server_hello(offered: Version, r: &mut dyn Read) -> Verdict {
    read_reply(&offered.offer(), r, false).verdict
}

/// `warned`: an unrecognized_name warning was read already; one is enough.
pub(crate) fn read_reply(offer: &Offer, r: &mut dyn Read, warned: bool) -> Reply {
    let unknown = |s: String| Reply::from(Verdict::Unknown(s));
    let mut header = [0u8; 5];
    match read_up_to(r, &mut header) {
        Ok(0) => return unknown("the server closed the connection without replying".into()),
        Ok(5) => {}
        Ok(n) => return unknown(format!("truncated record header ({n} of 5 bytes)")),
        Err(e) => return unknown(io_reason(&e)),
    }
    let content_type = header[0];
    if content_type != 21 && content_type != 22 {
        return unknown(format!("the reply is not a TLS handshake or alert record (first byte 0x{content_type:02x})"));
    }
    if header[1] != 3 {
        return unknown(format!("the reply is not a TLS record (record version 0x{:02x}{:02x})", header[1], header[2]));
    }
    let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    if len > MAX_RECORD {
        return unknown(format!("a record of {len} bytes exceeds the 16 KiB limit"));
    }
    if len == 0 {
        return unknown("the server sent an empty record".into());
    }
    let mut body = vec![0u8; len];
    match read_up_to(r, &mut body) {
        Ok(n) if n == len => {}
        Ok(n) => return unknown(format!("truncated record ({n} of {len} bytes)")),
        Err(e) => return unknown(io_reason(&e)),
    }
    if content_type == 21 {
        let [_level, description, ..] = body[..] else {
            return unknown("truncated alert".into());
        };
        if body[..] == [1, 112] && !warned {
            // The server does not know the name but goes on: its ServerHello
            // is the next record.
            return read_reply(offer, r, true);
        }
        let name = alert_name(description);
        let reply = if description == 70 {
            Verdict::NotAccepted(format!("the server refused {} with a protocol_version alert", offer.label)).into()
        } else if description == 40 {
            unknown(format!(
                "the server sent a {name} ({description}) alert; it may accept {} with cipher suites this probe does not offer",
                offer.label
            ))
        } else {
            unknown(format!("the server sent a {name} ({description}) alert"))
        };
        return Reply { alert: Some(description), ..reply };
    }
    let verdict = server_hello(offer, &body);
    let chain = verdict.is_accepted().then(|| certificates(body, r));
    Reply { verdict, chain, alert: None }
}

/// The certificates after the ServerHello at the start of `flight`, the body
/// of the first handshake record; the next ones are read from `r`.
fn certificates(mut flight: Vec<u8>, r: &mut dyn Read) -> Result<Chain, String> {
    let u24 = |b: &[u8]| (usize::from(b[0]) << 16) | (usize::from(b[1]) << 8) | usize::from(b[2]);
    let (mut at, mut left) = (0, MAX_FLIGHT.saturating_sub(flight.len()));
    // The ServerHello, then the next message.
    for wanted in [2u8, 11] {
        let end = loop {
            let known = flight.get(at..at + 4);
            if let Some(&found) = known.map(|h| &h[0]).filter(|t| **t != wanted) {
                return Err(format!("the server sent a handshake message of type {found} where its certificate belongs"));
            }
            let end = known.map(|h| at + 4 + u24(&h[1..]));
            match end {
                Some(end) if end > MAX_FLIGHT => return Err(format!("the server announces {end} bytes, more than {MAX_FLIGHT}")),
                Some(end) if end <= flight.len() => break end,
                _ => next_record(&mut flight, &mut left, r)?,
            }
        };
        if wanted == 11 {
            return listed(&flight[at + 4..end]).ok_or_else(|| "the server's list of certificates is malformed".into());
        }
        at = end;
    }
    Err("the server sent no certificate".into())
}

/// Append the body of the next handshake record to `flight`, which takes from
/// what is `left` to read.
fn next_record(flight: &mut Vec<u8>, left: &mut usize, r: &mut dyn Read) -> Result<(), String> {
    let mut header = [0u8; 5];
    match read_up_to(r, &mut header) {
        Ok(5) => {}
        Ok(_) => return Err("the server closed the connection before its certificate".into()),
        Err(e) => return Err(format!("before the server's certificate: {}", io_reason(&e))),
    }
    let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    if header[0] == 21 {
        return Err("the server sent an alert before its certificate".into());
    }
    if header[0] != 22 || header[1] != 3 || len == 0 || len > MAX_RECORD {
        return Err("what follows the ServerHello is not a handshake record".into());
    }
    *left = left.checked_sub(5 + len).ok_or_else(|| format!("the server's certificate is not in the first {MAX_FLIGHT} bytes"))?;
    let had = flight.len();
    flight.resize(had + len, 0);
    match read_up_to(r, &mut flight[had..]) {
        Ok(n) if n == len => Ok(()),
        Ok(_) => Err("the server closed the connection before its certificate".into()),
        Err(e) => Err(format!("before the server's certificate: {}", io_reason(&e))),
    }
}

/// The entries of a Certificate message (RFC 5246 section 7.4.2). `None` when
/// a length does not fit, or there is none.
fn listed(message: &[u8]) -> Option<Chain> {
    fn part(b: &[u8]) -> Option<(&[u8], &[u8])> {
        let (len, rest) = b.split_at_checked(3)?;
        rest.split_at_checked((usize::from(len[0]) << 16) | (usize::from(len[1]) << 8) | usize::from(len[2]))
    }
    let (mut list, after) = part(message)?;
    let mut out = Vec::new();
    while !list.is_empty() {
        let (der, rest) = part(list).filter(|(der, _)| !der.is_empty())?;
        out.push(der.to_vec());
        list = rest;
    }
    (after.is_empty() && !out.is_empty()).then_some(out)
}

/// The version and cipher suite of the ServerHello that `body`, the body of a
/// handshake record, should start with; or why it cannot be read.
fn chosen(body: &[u8]) -> Result<(u16, u16), String> {
    let truncated = || "truncated ServerHello".to_string();
    let &msg_type = body.first().ok_or_else(truncated)?;
    if msg_type != 2 {
        return Err(format!("the first handshake message (type {msg_type}) is not a ServerHello"));
    }
    // type(1) length(3) version(2) random(32) session_id_len(1)
    let fixed = body.get(..39).ok_or_else(truncated)?;
    let msg_len = (usize::from(fixed[1]) << 16) | (usize::from(fixed[2]) << 8) | usize::from(fixed[3]);
    let version = u16::from_be_bytes([fixed[4], fixed[5]]);
    let sid_len = usize::from(fixed[38]);
    if sid_len > 32 {
        return Err(format!("malformed ServerHello (session ID of {sid_len} bytes)"));
    }
    // version, random, session ID length and ID, cipher suite, compression.
    if msg_len < 2 + 32 + 1 + sid_len + 2 + 1 {
        return Err(format!("malformed ServerHello (length {msg_len})"));
    }
    let suite = body.get(39 + sid_len..39 + sid_len + 2).ok_or_else(truncated)?;
    let suite = u16::from_be_bytes([suite[0], suite[1]]);
    if version >> 8 != 3 {
        return Err(format!("the ServerHello names {}, which is not TLS", version_name(version)));
    }
    Ok((version, suite))
}

/// How much of a reply [`older_version`] needs: a warning alert, a record
/// header and a ServerHello up to its cipher suite.
pub(crate) const REPLY_START: usize = 7 + 5 + 39 + 32 + 2;

/// The version up to TLS 1.2 that the server chose, from the `start` of what
/// it sent, for a handshake that rustls gave up. rustls does not say which
/// version it was. TLS 1.3 names 1.2 in this field, too.
pub(crate) fn older_version(start: &[u8]) -> Option<Older> {
    // An unrecognized_name warning, as in `read_reply`.
    let record = match start {
        [21, 3, _, 0, 2, 1, 112, rest @ ..] => rest,
        _ => start,
    };
    let [22, 3, _, _, _, body @ ..] = record else { return None };
    let (version, suite) = chosen(body).ok()?;
    (version <= 0x0303).then(|| Older::new(version, suite))
}

/// Judge the body of a handshake record that should start with a ServerHello.
fn server_hello(offer: &Offer, body: &[u8]) -> Verdict {
    let unknown = |s: String| Verdict::Unknown(s);
    let (version, suite) = match chosen(body) {
        Ok(x) => x,
        Err(why) => return unknown(why),
    };
    if version > offer.version {
        return unknown(format!("the server chose {}, above the {} offered (a protocol violation)", version_name(version), offer.label));
    }
    if version < offer.version {
        return Verdict::Older(Older::new(version, suite));
    }
    match offer.suites.iter().find(|(id, _)| *id == suite) {
        Some((_, name)) => Verdict::Accepted { cipher: (*name).to_string() },
        None => unknown(format!("the server chose cipher suite 0x{suite:04x}, which was not offered")),
    }
}

/// Reply budget when the stream carries no read timeout (connections made by
/// the probe always do).
pub(crate) const DEFAULT_REPLY_BUDGET: Duration = Duration::from_secs(10);

/// A stream whose reads and writes together must finish by `until`: each
/// read or write may wait only for the time left, so a peer trickling a
/// byte at a time cannot hold the probe past one budget. Used for the legacy
/// ServerHello, the rustls handshake and the SSH banner and KEXINIT (AQ-07).
pub(crate) struct ByDeadline<'a> {
    pub(crate) s: &'a mut TcpStream,
    pub(crate) until: Instant,
}

impl ByDeadline<'_> {
    fn left(&self) -> std::io::Result<Duration> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::new(ErrorKind::TimedOut, "the server did not finish within the probe timeout"));
        }
        Ok(left)
    }
}

impl Read for ByDeadline<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.left()?;
        self.s.set_read_timeout(Some(left))?;
        self.s.read(buf)
    }
}

impl Write for ByDeadline<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let left = self.left()?;
        self.s.set_write_timeout(Some(left))?;
        self.s.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.s.flush()
    }
}

/// The deadline for one exchange on `s`: its read timeout (the probe's
/// timeout) from now.
pub(crate) fn deadline(s: &TcpStream) -> Instant {
    Instant::now() + s.read_timeout().ok().flatten().unwrap_or(DEFAULT_REPLY_BUDGET)
}

/// Offer `version` over one fresh connection from `connect` and judge the
/// reply. Never fails: a connection that cannot be made or used is
/// [`Verdict::Unknown`].
pub fn probe_version(version: Version, host: &str, connect: &mut dyn FnMut() -> std::io::Result<TcpStream>) -> Verdict {
    ask(&version.offer(), host, connect).verdict
}

/// [`exchange`] over one fresh connection from `connect`.
pub(crate) fn ask(offer: &Offer, host: &str, connect: &mut dyn FnMut() -> std::io::Result<TcpStream>) -> Reply {
    match connect() {
        Ok(s) => exchange(offer, host, s),
        Err(e) => Verdict::Unknown(no_connection(&e)).into(),
    }
}

/// Send the ClientHello of `offer` over `sock`, judge the reply and close.
pub(crate) fn exchange(offer: &Offer, host: &str, mut sock: TcpStream) -> Reply {
    if let Err(e) = sock.write_all(&hello(offer, host)).and_then(|()| sock.flush()) {
        return Verdict::Unknown(format!("could not send the ClientHello: {}", aegisq_core::finding::redact(&e.to_string()))).into();
    }
    // The whole reply must arrive within one timeout, not one timeout per
    // read: a server trickling a byte at a time would otherwise hold the
    // probe for days.
    let until = deadline(&sock);
    let reply = read_reply(offer, &mut ByDeadline { s: &mut sock, until }, false);
    let _ = sock.shutdown(std::net::Shutdown::Both);
    reply
}

/// Offer TLS 1.0 and then TLS 1.1, one connection each.
pub fn probe(host: &str, connect: &mut dyn FnMut() -> std::io::Result<TcpStream>) -> LegacyObservation {
    let mut out = LegacyObservation::default();
    for v in Version::ALL {
        let Reply { verdict, chain, .. } = ask(&v.offer(), host, connect);
        out.results.push((v, verdict));
        out.certificates.extend(chain.map(|c| (v, c)));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_trickling_reply_is_cut_off_at_one_timeout() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut c, _) = listener.accept().unwrap();
            let mut hello = [0u8; 512];
            let _ = c.read(&mut hello);
            // A valid header promising 16 KiB, then one byte every 100 ms.
            let _ = c.write_all(&[22, 3, 1, 0x40, 0]);
            for _ in 0..40 {
                if c.write_all(&[2]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        });
        let started = Instant::now();
        let verdict = probe_version(Version::Tls10, "bank.example", &mut || {
            let s = TcpStream::connect(addr)?;
            s.set_read_timeout(Some(Duration::from_millis(500)))?;
            Ok(s)
        });
        let took = started.elapsed();
        assert!(matches!(&verdict, Verdict::Unknown(r) if r.contains("no reply within the timeout")), "{verdict:?}");
        assert!(took < Duration::from_secs(2), "took {took:?}");
        let _ = server.join();
    }

    fn judge(offered: Version, data: &[u8]) -> Verdict {
        read_server_hello(offered, &mut &data[..])
    }

    #[test]
    fn the_hello_is_one_well_formed_record() {
        for v in Version::ALL {
            for host in ["bank.example", "10.0.0.1", "::1"] {
                let h = client_hello(v, host);
                assert_eq!(&h[..3], &[22, 3, 1]);
                assert_eq!(usize::from(u16::from_be_bytes([h[3], h[4]])), h.len() - 5);
                assert_eq!(h[5], 1, "client_hello");
                assert_eq!(&h[9..11], &v.wire().to_be_bytes());
                assert_eq!(&h[11..43], RANDOM);
                assert!(!h.windows(2).any(|w| w == [0x56, 0x00]), "no TLS_FALLBACK_SCSV");
            }
        }
        assert!(client_hello(Version::Tls10, "bank.example").windows(12).any(|w| w == b"bank.example"));
        assert_eq!(client_hello(Version::Tls10, "bank.example"), client_hello(Version::Tls10, "bank.example"), "deterministic");
    }

    #[test]
    fn a_longest_host_name_fits() {
        let host = ["a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(61)].join(".");
        assert_eq!(host.len(), 253);
        let h = client_hello(Version::Tls11, &host);
        assert_eq!(usize::from(u16::from_be_bytes([h[3], h[4]])), h.len() - 5);
    }

    #[test]
    fn server_hello_without_session_id() {
        let mut rec = vec![22, 3, 1, 0, 42, 2, 0, 0, 38, 3, 1];
        rec.extend([0u8; 32]);
        rec.extend([0, 0x00, 0x2f, 0]);
        assert_eq!(judge(Version::Tls10, &rec), Verdict::Accepted { cipher: "TLS_RSA_WITH_AES_128_CBC_SHA".into() });
        // The same, offered TLS 1.1: the server chose TLS 1.0.
        assert!(matches!(judge(Version::Tls11, &rec), Verdict::Older(o) if o.weak_name() == Some("TLSv1.0")));
        // An SSL 3.0 answer is not TLS 1.0 acceptance.
        rec[10] = 0;
        assert!(matches!(judge(Version::Tls10, &rec), Verdict::Older(o) if o.weak_name() == Some("SSLv3")));
    }

    #[test]
    fn malformed_server_hellos_are_unknown() {
        let mut rec = vec![22, 3, 1, 0, 42, 2, 0, 0, 38, 3, 1];
        rec.extend([0u8; 32]);
        rec.extend([33, 0x00, 0x2f, 0]);
        assert!(matches!(judge(Version::Tls10, &rec), Verdict::Unknown(w) if w.contains("session ID of 33 bytes")));
        rec[43] = 0;
        rec[8] = 10;
        assert!(matches!(judge(Version::Tls10, &rec), Verdict::Unknown(w) if w.contains("length 10")));
        assert!(matches!(judge(Version::Tls10, &[21, 3, 1, 0, 1, 2]), Verdict::Unknown(w) if w == "truncated alert"));
        assert!(matches!(judge(Version::Tls10, &[22, 3, 1, 0, 0]), Verdict::Unknown(w) if w.contains("empty record")));
        assert!(matches!(judge(Version::Tls10, &[22, 2, 0, 0, 1, 2]), Verdict::Unknown(w) if w.contains("not a TLS record")));
    }

    #[test]
    fn the_read_is_bounded() {
        struct Counting<'a>(&'a [u8], usize);
        impl Read for Counting<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let n = self.0.read(buf)?;
                self.1 += n;
                Ok(n)
            }
        }
        let mut data = vec![22, 3, 1, 0x40, 0x00, 2];
        data.extend(vec![0u8; 3 * MAX_RECORD]);
        let mut r = Counting(&data, 0);
        let v = read_server_hello(Version::Tls10, &mut r);
        assert!(matches!(v, Verdict::Unknown(_)), "{v:?}");
        assert!(r.1 <= 5 + MAX_RECORD, "read {} bytes", r.1);
    }

    /// U6-F11: a server that does not know the name warns and goes on. The
    /// warning used to be taken for its answer.
    #[test]
    fn a_server_name_warning_does_not_hide_the_server_hello() {
        let warning = [21, 3, 1, 0, 2, 1, 112];
        let mut hello = vec![22, 3, 1, 0, 42, 2, 0, 0, 38, 3, 1];
        hello.extend([0u8; 32]);
        hello.extend([0, 0x00, 0x2f, 0]);
        assert!(judge(Version::Tls10, &[&warning[..], &hello].concat()).is_accepted());
        // One warning only, and only this one; a fatal alert is an answer.
        let unknown = |data: &[u8]| matches!(judge(Version::Tls10, data), Verdict::Unknown(w) if w.contains("alert"));
        assert!(unknown(&[&warning[..], &warning, &hello].concat()));
        assert!(unknown(&[&[21, 3, 1, 0, 2, 2, 112][..], &hello].concat()));
        assert!(unknown(&[&[21, 3, 1, 0, 2, 1, 90][..], &hello].concat()));
    }
}
