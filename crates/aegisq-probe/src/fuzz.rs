//! Fuzz entry points (not part of the library API).
//!
//! Each function takes arbitrary bytes, runs one parser of untrusted input
//! and checks the invariants that must hold for every input; a violation
//! panics, which libFuzzer reports as a crash. The cargo-fuzz targets in
//! `fuzz/` call these, and `crates/aegisq-cli/tests/fuzz_corpus.rs` replays
//! the committed corpora through them on stable Rust. Nothing here opens a
//! connection: the SSH, SMTP, LDAP, PostgreSQL, ServerHello and SOCKS5
//! targets read from the input bytes.

use crate::allow::{one_host, AllowList, Protocol, Target};
use crate::socks::{self, Credentials, Destination, SocksError};
use crate::ssh;
use crate::starttls::{self, ldap, postgres, smtp, Plaintext, StarttlsError};
use aegisq_core::untrusted::is_unsafe_char;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::time::Duration;

/// What a server sends first, as `aegisq probe` reads it: the version banner
/// (after any pre-banner lines), then the unencrypted KEXINIT packet. Parsed
/// observations become findings; their text must hold no control or
/// bidirectional characters
/// and every finding is located at the probed endpoint.
pub fn fuzz_ssh_server(data: &[u8]) {
    let Ok(k) = ssh::read_kexinit(&mut std::io::BufReader::new(data)) else { return };
    assert!(k.banner.starts_with("SSH-2.0-") || k.banner.starts_with("SSH-1.99-"), "accepted banner {:?}", k.banner);
    let t = Target::new(Protocol::Ssh, "fuzz.example", 22);
    for f in crate::ssh_findings(&t, &k) {
        assert_eq!(f.location.path, "ssh://fuzz.example:22");
        assert_eq!(f.location.line, None);
        for text in std::iter::once(&f.evidence).chain(&f.notes) {
            assert!(!text.chars().any(is_unsafe_char), "control character in finding text: {text:?}");
        }
    }
}

/// A server's reply to the TLS 1.0/1.1 ClientHello, as `aegisq probe` reads
/// it (`legacy::read_reply`). The first byte picks the version offered
/// (even: TLS 1.0, odd: TLS 1.1); the rest is the reply. At most one warning
/// alert, a record header and 128 KiB are read, and more than one record only
/// for the certificates of a version that was accepted, which come from the
/// reply; "accepted" means a cipher suite the probe offered; every reason is printable and bounded; and only an
/// accepted or older version reaches a finding, located at the endpoint.
pub fn fuzz_server_hello(data: &[u8]) {
    use crate::legacy::{self, Verdict, Version};
    let Some((&selector, reply)) = data.split_first() else { return };
    let offered = if selector % 2 == 0 { Version::Tls10 } else { Version::Tls11 };
    let mut reader = reply;
    let answer = legacy::read_reply(&offered.offer(), &mut reader, false);
    let verdict = answer.verdict;
    let consumed = reply.len() - reader.len();
    assert!(consumed <= legacy::MAX_REPLY, "read {consumed} bytes of the reply");
    match &verdict {
        Verdict::Accepted { cipher } => {
            assert!(legacy::OFFERED_SUITES.iter().any(|(_, n)| n == cipher), "accepted a suite never offered: {cipher}")
        }
        Verdict::Older(o) => {
            assert!(o.version < offered.wire() && o.weak_name().is_some(), "{o:?} is not older than {}", offered.label());
        }
        Verdict::NotAccepted(why) | Verdict::Unknown(why) => {
            assert!(!why.is_empty() && why.len() <= 200, "reason {why:?}");
            assert!(!why.chars().any(is_unsafe_char), "control character in {why:?}");
        }
    }
    assert_eq!(answer.chain.is_some(), verdict.is_accepted(), "certificates belong to a version that was accepted");
    match &answer.chain {
        Some(Ok(chain)) => {
            let bytes: usize = chain.iter().map(|der| 3 + der.len()).sum();
            assert!(bytes > 0 && bytes < reply.len() && bytes < legacy::MAX_FLIGHT, "{bytes} bytes of certificates");
        }
        Some(Err(why)) => assert!(!why.is_empty() && why.len() <= 200 && !why.chars().any(is_unsafe_char), "reason {why:?}"),
        None => {}
    }
    let t = Target::new(Protocol::Tls, "fuzz.example", 443);
    let obs = legacy::LegacyObservation { results: vec![(offered, verdict.clone())], ..Default::default() };
    let fs = crate::legacy_findings(&t, &Default::default(), &obs);
    let weak = match &verdict {
        Verdict::Accepted { .. } => Some(offered.weak_name()),
        Verdict::Older(o) => o.weak_name(),
        _ => None,
    };
    assert_eq!(fs.len(), usize::from(weak.is_some()));
    for f in fs {
        assert_eq!(f.location.path, "tls://fuzz.example:443");
        let aegisq_core::AssetKind::Protocol(p) = &f.asset else { panic!("not a protocol finding") };
        assert_eq!(p.weak_versions, weak.as_slice());
        for text in std::iter::once(&f.evidence).chain(&f.notes) {
            assert!(!text.chars().any(is_unsafe_char), "control character in finding text: {text:?}");
        }
    }
}

/// A host the allow-list may hold: the canonical address of one host, or a host name of 1 to 253
/// characters in labels of letters, digits and inner hyphens. Never a
/// wildcard, range, URL or path.
fn exact_host(host: &str) -> bool {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return one_host(ip) == Some(ip);
    }
    (1..=253).contains(&host.len())
        && host.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
}

/// An address pin names one host: not unspecified, multicast or broadcast,
/// and the same address as the host when the host is itself one.
fn exact_pin(pin: IpAddr, host: &str) -> bool {
    one_host(pin) == Some(pin) && host.parse::<IpAddr>().map_or(true, |h| h == pin)
}

/// An environment variable name: letters, digits and `_`, not starting with
/// a digit, at most 128 bytes.
fn env_name(n: &str) -> bool {
    (1..=128).contains(&n.len())
        && !n.starts_with(|c: char| c.is_ascii_digit())
        && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// `AllowList::from_toml` (docs/ALLOWLIST.md). A list that loads names only
/// exact endpoints (one host, a non-zero port, no wildcard or range, a pin
/// that names one host); every proxy a target uses is one of the file's own
/// `[[proxy]]` entries and just as exact; credentials are only ever
/// environment variable names; no two targets share `protocol://host:port`;
/// and selecting an entry by its own name gives back exactly that entry.
pub fn fuzz_allow_list(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else { return };
    let Ok(list) = AllowList::from_toml(text) else { return };
    assert!(!list.targets.is_empty());
    assert_eq!(list.select(&[]).expect("an empty selection is every target"), list.targets);
    for p in &list.proxies {
        assert_ne!(p.port, 0, "proxy port 0 accepted");
        assert!(exact_host(&p.host), "proxy host {:?} is not one exact host", p.host);
        assert!(p.address.is_none_or(|a| exact_pin(a, &p.host)), "proxy pin {:?}", p.address);
        assert_eq!(p.username_env.is_some(), p.password_env.is_some(), "one credential variable without the other");
        for v in [&p.username_env, &p.password_env].into_iter().flatten() {
            assert!(env_name(v), "{v:?} is not an environment variable name");
        }
        assert_eq!(list.proxies.iter().filter(|q| q.name == p.name).count(), 1, "proxy {:?} defined twice", p.name);
    }
    for (i, t) in list.targets.iter().enumerate() {
        assert_ne!(t.port, 0, "port 0 accepted");
        assert!(exact_host(&t.host), "host {:?} is not one exact host", t.host);
        assert!(t.address.is_none_or(|a| exact_pin(a, &t.host)), "pin {:?} for {t}", t.address);
        if let Some(p) = &t.proxy {
            assert!(list.proxies.contains(p), "{t} uses a proxy that is not an entry of the list");
        }
        assert!(list.targets[..i].iter().all(|o| o.to_string() != t.to_string()), "{t} listed twice");
        assert_eq!(list.select(&[t.to_string()]).expect("a listed target"), std::slice::from_ref(t), "selecting {t}");
    }
}

/// A server played from bytes: it sends `replies[0]` on connect and the
/// next reply after each complete line the client writes (or, made with
/// [`ScriptedServer::binary`], after each write), in reads of at most `chunk`
/// bytes, then nothing (end of stream). Records what the client sent.
pub(crate) struct ScriptedServer<'a> {
    replies: Vec<&'a [u8]>,
    next: usize,
    current: &'a [u8],
    chunk: usize,
    lines: bool,
    pub sent: Vec<u8>,
}

impl<'a> ScriptedServer<'a> {
    pub fn new(replies: Vec<&'a [u8]>, chunk: usize) -> Self {
        let current = replies.first().copied().unwrap_or_default();
        ScriptedServer { replies, next: 1, current, chunk: chunk.max(1), lines: true, sent: Vec::new() }
    }

    /// For binary protocols (LDAP, PostgreSQL), whose requests are not lines.
    pub fn binary(replies: Vec<&'a [u8]>, chunk: usize) -> Self {
        ScriptedServer { lines: false, ..Self::new(replies, chunk) }
    }
}

impl Read for ScriptedServer<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.current.len().min(buf.len()).min(self.chunk);
        buf[..n].copy_from_slice(&self.current[..n]);
        self.current = &self.current[n..];
        Ok(n)
    }
}

impl Write for ScriptedServer<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.sent.extend_from_slice(buf);
        if !self.lines || buf.ends_with(b"\n") {
            self.current = self.replies.get(self.next).copied().unwrap_or_default();
            self.next += 1;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Plaintext for ScriptedServer<'_> {
    fn limit_read(&mut self, _: Duration) -> std::io::Result<()> {
        Ok(())
    }
}

/// Split SMTP fuzz input into the read size and the three replies: the
/// first byte sets the read size (1 to 256 bytes), the next two pairs of
/// bytes the lengths (big-endian) of the greeting and of the EHLO reply, and
/// the rest is the reply to STARTTLS.
fn smtp_script(data: &[u8]) -> Option<(usize, [&[u8]; 3])> {
    let (&chunk, rest) = data.split_first()?;
    let len = |b: &[u8]| b.get(..2).map_or(0, |b| usize::from(u16::from_be_bytes([b[0], b[1]])));
    let (n1, n2) = (len(rest), len(rest.get(2..).unwrap_or_default()));
    let body = rest.get(4..).unwrap_or_default();
    let (greeting, body) = body.split_at(n1.min(body.len()));
    let (ehlo, ready) = body.split_at(n2.min(body.len()));
    Some((usize::from(chunk) + 1, [greeting, ehlo, ready]))
}

/// An SMTP server's replies, as `aegisq probe` reads them for an
/// `smtp-starttls` target. The whole input is first parsed as one reply
/// (`starttls::parse_reply`), then played as a server (see [`smtp_script`]).
/// An accepted reply has a code from 200 to 559 and 1 to 64 lines of text
/// without control characters; the client sends nothing but
/// `EHLO aegisq-probe` and then `STARTTLS`, exactly, the latter only after a
/// 250 reply advertising STARTTLS, and succeeds only after both; refusals and
/// malformed-reply errors are bounded and free of control characters.
pub fn fuzz_smtp_reply(data: &[u8]) {
    if let Ok(Some((reply, used))) = starttls::parse_reply(data) {
        assert!((1..=data.len()).contains(&used));
        assert!((200..=559).contains(&reply.code), "code {}", reply.code);
        assert!((1..=starttls::MAX_LINES).contains(&reply.lines.len()));
        for l in &reply.lines {
            // U+FFFD replacements take three bytes each.
            assert!(l.len() <= 3 * starttls::MAX_LINE, "line of {} bytes", l.len());
            assert!(!l.chars().any(char::is_control), "control character in {l:?}");
        }
        assert_eq!(starttls::parse_reply(&data[..used]).ok().flatten().map(|(r, _)| r), Some(reply));
    }

    let Some((chunk, [greeting, ehlo, ready])) = smtp_script(data) else { return };
    let mut server = ScriptedServer::new(vec![greeting, ehlo, ready], chunk);
    let result = smtp::starttls(&mut server, Duration::from_secs(1));
    let both = [smtp::EHLO, smtp::STARTTLS].concat();
    assert!([&b""[..], smtp::EHLO, &both].contains(&server.sent.as_slice()), "the client sent {:?}", String::from_utf8_lossy(&server.sent));
    if server.sent == both {
        let reply = starttls::parse_reply(ehlo).ok().flatten().expect("STARTTLS sent after an unparsable EHLO reply").0;
        assert!(reply.code == 250 && smtp::advertises_starttls(&reply.lines), "STARTTLS sent after {reply:?}");
    }
    match result {
        Ok(()) => assert_eq!(server.sent, both, "succeeded without sending both commands"),
        Err(e @ (StarttlsError::Refused(_) | StarttlsError::Malformed(_))) => {
            let text = e.to_string();
            assert!(text.chars().count() <= 200, "error of {} characters", text.chars().count());
            assert!(!text.chars().any(char::is_control), "control character in {text:?}");
        }
        Err(StarttlsError::Io(_)) => {}
    }
}

/// An error from a STARTTLS exchange is printable and bounded.
fn check_starttls_error(e: &StarttlsError) {
    let text = e.to_string();
    assert!(text.chars().count() <= 200, "error of {} characters", text.chars().count());
    assert!(!text.chars().any(char::is_control), "control character in {text:?}");
}

/// An LDAP server's response to the StartTLS ExtendedRequest, as `aegisq
/// probe` reads it for an `ldap-starttls` target, and the same bytes as a
/// PostgreSQL server's answer to the SSLRequest (`postgres-starttls`). The
/// first byte sets the read size (1 to 256 bytes); the rest is parsed as one
/// response (`ldap::parse_response`), then played as the server's reply to
/// both exchanges. The parser never waits for more than
/// `ldap::MAX_RESPONSE` bytes; a parsed response has a message ID and result
/// code from 0 to 2^31-1 and a printable diagnostic of at most 80
/// characters; each client sends exactly its one documented request and
/// nothing else; LDAP succeeds only on a whole ExtendedResponse to message
/// ID 1 with result code 0 and no data read after it, PostgreSQL only on a
/// lone `S`; errors are bounded and free of control characters.
pub fn fuzz_ldap_ber(data: &[u8]) {
    let Some((&chunk, reply)) = data.split_first() else { return };
    let read = (usize::from(chunk) + 1).min(starttls::MAX_LINE);
    match ldap::parse_response(reply) {
        Ok(Some((r, used))) => {
            assert!((1..=reply.len().min(ldap::MAX_RESPONSE)).contains(&used), "used {used} of {}", reply.len());
            assert!(r.message_id <= i32::MAX as u32 && r.result_code <= i32::MAX as u32, "{r:?}");
            assert!(r.diagnostic.chars().count() <= 80, "diagnostic of {} characters", r.diagnostic.chars().count());
            assert!(!r.diagnostic.chars().any(char::is_control), "control character in {:?}", r.diagnostic);
            assert_eq!(ldap::parse_response(&reply[..used]).ok().flatten(), Some((r, used)));
        }
        Ok(None) => assert!(reply.len() < ldap::MAX_RESPONSE, "waits for more after {} bytes", reply.len()),
        Err(e) => check_starttls_error(&e),
    }

    let mut server = ScriptedServer::binary(vec![&[][..], reply], read);
    let result = ldap::starttls(&mut server, Duration::from_secs(1));
    assert_eq!(server.sent, ldap::REQUEST, "the LDAP client sent {:02x?}", server.sent);
    match &result {
        Ok(()) => {
            let (r, used) = ldap::parse_response(reply).ok().flatten().expect("StartTLS accepted an unparsable response");
            assert_eq!((r.message_id, r.result_code), (ldap::MESSAGE_ID, 0), "StartTLS accepted {r:?}");
            assert_eq!(reply.len().min(used.div_ceil(read) * read), used, "StartTLS accepted data read after the response");
        }
        Err(e) => check_starttls_error(e),
    }

    let mut server = ScriptedServer::binary(vec![&[][..], reply], read);
    let result = postgres::starttls(&mut server, Duration::from_secs(1));
    assert_eq!(server.sent, postgres::SSL_REQUEST, "the PostgreSQL client sent {:02x?}", server.sent);
    match &result {
        Ok(()) => assert_eq!(&reply[..reply.len().min(read)], b"S", "SSL accepted after {:02x?}", &reply[..reply.len().min(read)]),
        Err(e) => check_starttls_error(e),
    }
}

/// A server played from one byte stream: reads return at most `chunk` bytes
/// of it in order, whatever the client writes, and then end of stream.
/// Records what the client sent. Suits binary protocols whose client reads
/// exactly the length of each reply (SOCKS5).
pub(crate) struct ByteServer<'a> {
    data: &'a [u8],
    chunk: usize,
    pub sent: Vec<u8>,
}

impl<'a> ByteServer<'a> {
    pub fn new(data: &'a [u8], chunk: usize) -> Self {
        ByteServer { data, chunk: chunk.max(1), sent: Vec::new() }
    }

    /// Bytes not read yet.
    pub fn remaining(&self) -> usize {
        self.data.len()
    }
}

impl Read for ByteServer<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.data.len().min(buf.len()).min(self.chunk);
        buf[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        Ok(n)
    }
}

impl Write for ByteServer<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.sent.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Plaintext for ByteServer<'_> {
    fn limit_read(&mut self, _: Duration) -> std::io::Result<()> {
        Ok(())
    }
}

/// The credentials the `socks_reply` target authenticates with; no error
/// may repeat them.
const FUZZ_USER: &str = "fuzz-socks-user";
const FUZZ_PASS: &str = "fuzz-socks-pass";

/// A SOCKS5 proxy's replies, as `aegisq probe` reads them for a proxied
/// target (`socks::connect`). The first byte picks the destination (bits 0
/// and 1: an IPv4 pin, an IPv6 pin, or a host name for the proxy to
/// resolve), whether credentials are used (bit 2) and the read size (bits 3
/// to 7: 1 to 32 bytes); the rest is everything the proxy sends. The client
/// sends nothing but the documented greeting, then the RFC 1929 request only
/// after the proxy chose username and password, then the CONNECT request
/// only after an acceptable method (and accepted credentials), in that
/// order and exactly; it reads at most the two short replies and
/// `socks::MAX_REPLY` bytes, and succeeds only after sending all of it and
/// a reply of success; errors are bounded, free of control characters, and
/// never repeat the credentials.
pub fn fuzz_socks_reply(data: &[u8]) {
    let Some((&mode, reply)) = data.split_first() else { return };
    let dest = match mode & 3 {
        0 => Destination::Ip(IpAddr::from([192, 0, 2, 10])),
        1 => Destination::Ip(IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0xa])),
        _ => Destination::Domain("fuzz.example".into()),
    };
    let creds = (mode & 4 != 0).then(|| Credentials::new(FUZZ_USER, FUZZ_PASS).expect("valid fuzz credentials"));
    let mut server = ByteServer::new(reply, usize::from(mode >> 3) + 1);
    let result = socks::connect(&mut server, &dest, 443, creds.as_ref(), Duration::from_secs(1));
    let consumed = reply.len() - server.remaining();
    assert!(consumed <= 2 + 2 + socks::MAX_REPLY, "read {consumed} bytes of the replies");

    let greeting = socks::greeting(creds.is_some()).to_vec();
    let auth = creds.as_ref().map(socks::auth_request).unwrap_or_default();
    let connect = socks::connect_request(&dest, 443).expect("a valid request");
    let full = [&greeting[..], &auth, &connect].concat();
    let allowed: Vec<Vec<u8>> = if auth.is_empty() {
        vec![greeting.clone(), full.clone()]
    } else {
        vec![greeting.clone(), [&greeting[..], &auth].concat(), full.clone()]
    };
    assert!(allowed.contains(&server.sent), "the client sent {:?}", server.sent);
    if !auth.is_empty() && server.sent.len() > greeting.len() {
        assert_eq!(reply.get(..2), Some(&[socks::VERSION, socks::METHOD_USERNAME_PASSWORD][..]), "authenticated without being asked");
    }
    if server.sent == full {
        let accepted = if auth.is_empty() { reply.get(..2) == Some(&[5, 0]) } else { reply.get(..4) == Some(&[5, 2, 1, 0]) };
        assert!(accepted, "CONNECT sent without an accepted method and credentials");
    }
    match result {
        Ok(()) => {
            assert_eq!(server.sent, full, "succeeded without sending every request");
            let at = if auth.is_empty() { 2 } else { 4 };
            assert_eq!(reply.get(at..at + 2), Some(&[socks::VERSION, 0][..]), "succeeded on a refusal");
        }
        Err(e) => {
            assert!(!matches!(e, SocksError::Credentials(_)), "valid credentials refused: {e}");
            let text = e.to_string();
            assert!(text.chars().count() <= 200, "error of {} characters", text.chars().count());
            assert!(!text.chars().any(is_unsafe_char), "control character in {text:?}");
            assert!(!text.contains(FUZZ_USER) && !text.contains(FUZZ_PASS), "an error repeats the credentials: {text}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scripted_socks_sessions_satisfy_the_target() {
        let ok_v4 = [5u8, 0, 0, 1, 10, 0, 0, 9, 4, 0x38];
        // IPv4 pin, no credentials, reads of 1 byte.
        fuzz_socks_reply(&[&[0][..], &[5, 0], &ok_v4].concat());
        // Host name, credentials, reads of 32 bytes.
        fuzz_socks_reply(&[&[0b1111_1110][..], &[5, 2, 1, 0], &ok_v4].concat());
        // Refusals at each step.
        for reply in [&[5u8, 0xff][..], &[5, 2, 1, 1], &[5, 2, 1, 0, 5, 2]] {
            fuzz_socks_reply(&[&[6][..], reply].concat());
        }
        let mut s = ByteServer::new(&[5, 0, 5, 0, 0, 1, 1, 2, 3, 4, 0, 1], 3);
        socks::connect(&mut s, &Destination::Domain("a.example".into()), 1, None, Duration::from_secs(1)).unwrap();
        assert_eq!(s.remaining(), 0);
    }

    /// A ServerHello, and certificates that take more than one record, more
    /// than the probe reads, and less than they say.
    #[test]
    fn a_scripted_certificate_satisfies_the_target() {
        let u24 = |n: usize| (n as u32).to_be_bytes()[1..].to_vec();
        let mut hello = vec![2, 0, 0, 38, 3, 1];
        hello.extend([0u8; 32]);
        hello.extend([0, 0x00, 0x2f, 0]);
        for (der, record) in [(100, 16_000), (100, 1), (40_000, 16_000), (120_000, 16_384), (131_000, 16_384), (200_000, 16_384)] {
            let certificate = [u24(der), vec![7u8; der]].concat();
            let list = [u24(certificate.len()), certificate].concat();
            let flight = [hello.clone(), vec![11], u24(list.len()), list].concat();
            let records: Vec<u8> =
                flight.chunks(record.max(42)).flat_map(|c| [&[22, 3, 1][..], &(c.len() as u16).to_be_bytes(), c].concat()).collect();
            let answer = crate::legacy::read_reply(&crate::legacy::Version::Tls10.offer(), &mut &records[..], false);
            assert_eq!(answer.chain.unwrap().map_or(0, |c| c[0].len()), if der < 131_000 { der } else { 0 }, "{der}");
            for data in [&records[..], &records[..records.len() - 1]] {
                fuzz_server_hello(&[&[0][..], data].concat());
            }
        }
    }

    #[test]
    fn a_scripted_smtp_session_reaches_tls() {
        let (greeting, ehlo, ready) = (&b"220 mx\r\n"[..], &b"250-mx\r\n250 STARTTLS\r\n"[..], &b"220 go\r\n"[..]);
        let data = [&[2, 0, greeting.len() as u8, 0, ehlo.len() as u8][..], greeting, ehlo, ready].concat();
        let (chunk, script) = smtp_script(&data).unwrap();
        assert_eq!((chunk, script), (3, [greeting, ehlo, ready]));
        let mut server = ScriptedServer::new(script.to_vec(), chunk);
        smtp::starttls(&mut server, Duration::from_secs(1)).unwrap();
        fuzz_smtp_reply(&data);
    }

    #[test]
    fn exact_hosts() {
        for ok in ["bank.example", "10.0.0.1", "::1", "a-b.c"] {
            assert!(exact_host(ok), "{ok}");
        }
        for bad in ["", "0.0.0.0", "::ffff:10.0.0.1", "*.bank.example", "10.0.0.0/24", "https://x", "a..b", "-a.b", "a b"] {
            assert!(!exact_host(bad), "{bad}");
        }
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(exact_pin(ip("192.0.2.1"), "a.example") && exact_pin(ip("192.0.2.1"), "192.0.2.1"));
        for (pin, host) in [
            ("0.0.0.0", "a.example"),
            ("::ffff:0.0.0.0", "a.example"),
            ("ff02::1", "a.example"),
            ("255.255.255.255", "a.example"),
            ("192.0.2.2", "192.0.2.1"),
        ] {
            assert!(!exact_pin(ip(pin), host), "{pin} for {host}");
        }
        assert!(env_name("AEGISQ_X") && !env_name("1X") && !env_name("A-B") && !env_name(""));
    }

    #[test]
    fn the_v2_seed_loads_with_pins_proxies_and_new_protocols() {
        let seed = include_str!("../../../fuzz/corpus/allow_list/seed-allow-list-v2.toml");
        let list = AllowList::from_toml(seed).unwrap();
        assert!(list.targets.iter().any(|t| t.address.is_some()));
        assert!(list.targets.iter().any(|t| t.proxy.is_some()));
        assert!(list.targets.iter().any(|t| t.protocol == Protocol::SmtpStarttls));
        fuzz_allow_list(seed.as_bytes());
    }

    #[test]
    fn entry_points_accept_empty_and_arbitrary_input() {
        for data in
            [&b""[..], b"\0", b"\xff", b"SSH-2.0-x\r\n\0\0\0\x05\x04\x14abcd", b"[[target]]\nhost=\"a\"\nport=1\nprotocol=\"ssh\"\n"]
        {
            fuzz_ssh_server(data);
            fuzz_allow_list(data);
            fuzz_smtp_reply(data);
            fuzz_server_hello(data);
            fuzz_ldap_ber(data);
            fuzz_socks_reply(data);
        }
    }

    #[test]
    fn a_server_stream_with_a_kexinit_is_parsed() {
        let mut data = b"hello\r\nSSH-2.0-OpenSSH_9.9\r\n".to_vec();
        data.extend(ssh::tests::kexinit_packet(
            "mlkem768x25519-sha256,curve25519-sha256",
            "ssh-ed25519",
            "aes256-gcm@openssh.com",
            "hmac-sha2-256",
        ));
        let k = ssh::read_kexinit(&mut std::io::BufReader::new(&data[..])).unwrap();
        assert_eq!(k.banner, "SSH-2.0-OpenSSH_9.9");
        fuzz_ssh_server(&data);
    }
}
