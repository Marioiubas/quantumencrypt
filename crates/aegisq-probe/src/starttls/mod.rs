//! STARTTLS: upgrade a plaintext session to TLS before the TLS handshakes.
//!
//! For a STARTTLS target, every connection the TLS probe opens ([`crate::tls`])
//! first goes through the protocol's plaintext exchange here, which sends
//! only the fixed bytes its module documents, reads the server's replies with
//! a bounded parser, and hands the socket to rustls once the server has
//! agreed to start TLS. Nothing else is sent in plaintext: no `QUIT`, no
//! authentication, no mail, no bind, no startup message.
//!
//! | Protocol | Module | Sent in plaintext | Answer that starts TLS |
//! |---|---|---|---|
//! | `smtp-starttls` | [`smtp`] | `EHLO aegisq-probe\r\n`, then `STARTTLS\r\n` if advertised | `220` |
//! | `ldap-starttls` | [`ldap`] | one ExtendedRequest for OID 1.3.6.1.4.1.1466.20037 (31 bytes) | ExtendedResponse to message ID 1 with result code 0 |
//! | `postgres-starttls` | [`postgres`] | one SSLRequest (8 bytes) | the byte `S` |
//!
//! Every reply must arrive whole within the connection timeout (so a server
//! that trickles bytes cannot hold a connection open for longer). Bytes that
//! arrive together with a reply, ahead of the client's next command, are
//! refused rather than kept, so data injected after the server's go-ahead is
//! not silently passed to the TLS handshake. Bytes arriving later are read by
//! rustls as TLS, as on any TLS connection (THREAT_MODEL T15).

pub mod ldap;
pub mod postgres;
pub mod smtp;

use crate::allow::Protocol;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

/// Longest reply line accepted, including its CRLF (RFC 5321 §4.5.3.1.5).
pub const MAX_LINE: usize = 512;
/// Most lines accepted in one multi-line reply.
pub const MAX_LINES: usize = 64;
/// Longest piece of server text repeated in an error.
pub(crate) const MAX_QUOTE: usize = 80;

/// Why a plaintext session did not reach TLS.
#[derive(Debug, thiserror::Error)]
pub enum StarttlsError {
    /// The server answered within the protocol but will not start TLS.
    #[error("STARTTLS refused: {0}")]
    Refused(String),
    /// The server's bytes are not a valid reply, or exceed the bounds.
    #[error("STARTTLS failed: {0}")]
    Malformed(String),
    /// The connection failed, closed or timed out during the exchange.
    #[error("STARTTLS failed: {0}")]
    Io(String),
}

impl From<io::Error> for StarttlsError {
    fn from(e: io::Error) -> Self {
        match e.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => StarttlsError::Io("timed out waiting for the server's reply".into()),
            io::ErrorKind::UnexpectedEof => StarttlsError::Io("connection closed before the reply was complete".into()),
            _ => StarttlsError::Io(e.to_string()),
        }
    }
}

/// A plaintext connection whose reads can be bounded in time. Implemented for
/// [`TcpStream`]; the fuzz entry points implement it over input bytes.
pub trait Plaintext: Read + Write {
    /// Let the next read block for at most `d` (never zero).
    fn limit_read(&mut self, d: Duration) -> io::Result<()>;
}

impl Plaintext for TcpStream {
    fn limit_read(&mut self, d: Duration) -> io::Result<()> {
        self.set_read_timeout(Some(d))
    }
}

/// Run the plaintext exchange of `protocol` on `s` and return it ready for the
/// TLS handshake, with its read timeout set back to `timeout`. Protocols with
/// no plaintext phase return `s` unchanged.
pub fn upgrade(protocol: Protocol, mut s: TcpStream, timeout: Duration) -> Result<TcpStream, StarttlsError> {
    match protocol {
        Protocol::SmtpStarttls => smtp::starttls(&mut s, timeout)?,
        Protocol::LdapStarttls => ldap::starttls(&mut s, timeout)?,
        Protocol::PostgresStarttls => postgres::starttls(&mut s, timeout)?,
        Protocol::Tls | Protocol::Ssh => return Ok(s),
    }
    s.set_read_timeout(Some(timeout))?;
    Ok(s)
}

/// How TLS is reached for a STARTTLS protocol, for the note on the probe's
/// summary finding; `None` for protocols without a plaintext phase.
pub fn description(protocol: Protocol) -> Option<&'static str> {
    match protocol {
        Protocol::SmtpStarttls => Some("SMTP STARTTLS"),
        Protocol::LdapStarttls => Some("the LDAP StartTLS extended operation"),
        Protocol::PostgresStarttls => Some("a PostgreSQL SSLRequest"),
        Protocol::Tls | Protocol::Ssh => None,
    }
}

/// Untrusted server text, printable and bounded for an error message:
/// invalid UTF-8 replaced, control characters turned into spaces, surrounding
/// space trimmed, and at most [`MAX_QUOTE`] characters.
pub(crate) fn quote_text(bytes: &[u8]) -> String {
    let text: String = String::from_utf8_lossy(bytes).chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let text = text.trim();
    if text.chars().count() > MAX_QUOTE {
        return text.chars().take(MAX_QUOTE - 3).collect::<String>() + "...";
    }
    text.to_string()
}

/// One complete reply: its three-digit code and the text of each line (after
/// the code and separator), with control characters replaced by spaces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    pub code: u16,
    pub lines: Vec<String>,
}

impl Reply {
    /// The code and the first line's text, bounded, for an error message.
    pub fn quote(&self) -> String {
        let text = self.lines.first().map(String::as_str).unwrap_or("").trim();
        let mut q = format!("{} {text}", self.code);
        if q.chars().count() > MAX_QUOTE {
            q = q.chars().take(MAX_QUOTE - 3).collect::<String>() + "...";
        }
        q.trim_end().to_string()
    }
}

fn malformed(why: &str) -> StarttlsError {
    StarttlsError::Malformed(format!("malformed SMTP reply: {why}"))
}

/// Check the start of one reply line (`line` excludes the newline, and may
/// be incomplete): a code `[2-5][0-5][0-9]` matching `code` if one is
/// already known, then `-`, a space, or the end of the line.
fn check_prefix(line: &[u8], code: Option<&[u8]>) -> Result<(), StarttlsError> {
    for (i, b) in line.iter().take(3).enumerate() {
        let ok = match i {
            0 => (b'2'..=b'5').contains(b),
            1 => (b'0'..=b'5').contains(b),
            _ => b.is_ascii_digit(),
        };
        if !ok {
            return Err(malformed("a line does not start with a reply code"));
        }
    }
    if let Some(code) = code {
        if !code.starts_with(&line[..line.len().min(3)]) {
            return Err(malformed("the lines of one reply carry different codes"));
        }
    }
    if let Some(sep) = line.get(3) {
        if *sep != b'-' && *sep != b' ' {
            return Err(malformed("a reply code is not followed by '-' or a space"));
        }
    }
    Ok(())
}

/// Parse one reply from the start of `buf` (RFC 5321 §4.2: lines of
/// `code-text` ending with one `code text` or bare `code`, CRLF or LF
/// terminated). `Ok(None)` means more bytes are needed; `Ok(Some((reply,
/// used)))` means a complete reply took `used` bytes. Lines longer than
/// [`MAX_LINE`] bytes, replies of more than [`MAX_LINES`] lines, and any
/// other deviation are errors, detected as soon as the offending bytes
/// arrive.
pub fn parse_reply(buf: &[u8]) -> Result<Option<(Reply, usize)>, StarttlsError> {
    let mut pos = 0;
    let mut lines = Vec::new();
    let mut code: Option<&[u8]> = None;
    loop {
        let rest = &buf[pos..];
        let end = rest.iter().position(|&b| b == b'\n');
        let raw = &rest[..end.unwrap_or(rest.len())];
        if raw.len() + usize::from(end.is_some()) > MAX_LINE || (end.is_none() && raw.len() >= MAX_LINE) {
            return Err(malformed(&format!("a line is longer than {MAX_LINE} bytes")));
        }
        // A trailing CR is the line ending (or, while incomplete, may be).
        let line = raw.strip_suffix(b"\r").unwrap_or(raw);
        check_prefix(if end.is_some() || line.len() == 3 { line } else { raw }, code)?;
        let Some(end) = end else { return Ok(None) };
        if line.len() < 3 {
            return Err(malformed("a line does not start with a reply code"));
        }
        if line.contains(&b'\r') {
            return Err(malformed("a line holds a bare carriage return"));
        }
        if lines.len() == MAX_LINES {
            return Err(malformed(&format!("more than {MAX_LINES} lines in one reply")));
        }
        code = Some(&line[..3]);
        let text: String =
            String::from_utf8_lossy(line.get(4..).unwrap_or(&[])).chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
        lines.push(text);
        pos += end + 1;
        if line.get(3) != Some(&b'-') {
            let code = line[..3].iter().fold(0u16, |n, d| n * 10 + u16::from(d - b'0'));
            return Ok(Some((Reply { code, lines }, pos)));
        }
    }
}

/// Read one whole SMTP reply: [`read_message`] with [`parse_reply`].
pub fn read_reply<P: Plaintext>(s: &mut P, timeout: Duration) -> Result<Reply, StarttlsError> {
    read_message(s, timeout, parse_reply)
}

/// Read one whole message with `parse`, which answers `Ok(None)` while it
/// needs more bytes, and the message and the number of bytes it took once it
/// is complete; `parse` must bound how many bytes it waits for. The message
/// must arrive within `timeout`, and nothing may arrive with it: the server
/// has to wait for the client's next command or ClientHello.
pub fn read_message<P: Plaintext, T>(
    s: &mut P,
    timeout: Duration,
    parse: impl Fn(&[u8]) -> Result<Option<(T, usize)>, StarttlsError>,
) -> Result<T, StarttlsError> {
    let start = Instant::now();
    let mut buf: Vec<u8> = Vec::with_capacity(MAX_LINE);
    let mut chunk = [0u8; MAX_LINE];
    loop {
        if let Some((message, used)) = parse(&buf)? {
            if used != buf.len() {
                return Err(StarttlsError::Malformed("unexpected data after the server's reply".into()));
            }
            return Ok(message);
        }
        let left = timeout.saturating_sub(start.elapsed());
        if left.is_zero() {
            return Err(io::Error::from(io::ErrorKind::TimedOut).into());
        }
        s.limit_read(left)?;
        let n = match s.read(&mut chunk) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        buf.extend_from_slice(&chunk[..n]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(b: &[u8]) -> Result<Option<(Reply, usize)>, String> {
        parse_reply(b).map_err(|e| e.to_string())
    }

    fn complete(b: &[u8]) -> Reply {
        let (r, used) = parse(b).unwrap().expect("a complete reply");
        assert_eq!(used, b.len());
        r
    }

    #[test]
    fn single_and_multi_line_replies() {
        assert_eq!(complete(b"220 ready\r\n"), Reply { code: 220, lines: vec!["ready".into()] });
        assert_eq!(complete(b"250\r\n"), Reply { code: 250, lines: vec![String::new()] });
        let r = complete(b"250-mail.example\r\n250-STARTTLS\n250 SIZE 100\r\n");
        assert_eq!(r.code, 250);
        assert_eq!(r.lines, ["mail.example", "STARTTLS", "SIZE 100"]);
        // Bytes after the reply are left for the caller.
        assert_eq!(parse(b"220 a\r\n250 b\r\n").unwrap().unwrap().1, 7);
    }

    #[test]
    fn incomplete_replies_ask_for_more() {
        for b in [&b""[..], b"2", b"220", b"220 ready", b"250-a\r\n", b"250-a\r\n25", b"250-a\r\n250 b"] {
            assert_eq!(parse(b).unwrap(), None, "{:?}", String::from_utf8_lossy(b));
        }
    }

    #[test]
    fn malformed_replies_fail_as_soon_as_seen() {
        for (b, why) in [
            (&b"HTTP/1.1 200 OK\r\n"[..], "does not start with a reply code"),
            (b"H", "does not start with a reply code"),
            (b"120 too low\r\n", "does not start with a reply code"),
            (b"260 x\r\n", "does not start with a reply code"),
            (b"22\r\n", "does not start with a reply code"),
            (b"220x", "not followed by '-' or a space"),
            (b"220-a\r\n250 b\r\n", "different codes"),
            (b"220-a\r\n25", "different codes"),
            (b"220 a\rb\r\n", "bare carriage return"),
        ] {
            let e = parse(b).unwrap_err();
            assert!(e.contains(why), "{:?}: {e}", String::from_utf8_lossy(b));
        }
    }

    #[test]
    fn line_and_reply_bounds() {
        let line = |len: usize| [b"250 ".to_vec(), vec![b'a'; len - 6], b"\r\n".to_vec()].concat();
        assert_eq!(line(MAX_LINE).len(), MAX_LINE);
        assert!(parse(&line(MAX_LINE)).unwrap().is_some());
        assert!(parse(&line(MAX_LINE + 1)).unwrap_err().contains("longer than 512 bytes"));
        // An unterminated line fails once it can no longer fit.
        assert!(parse(b"2").unwrap().is_none());
        let open = [b"250 ".to_vec(), vec![b'a'; MAX_LINE]].concat();
        assert!(parse(&open).unwrap_err().contains("longer than 512 bytes"));

        let many = |n: usize| [b"250-x\r\n".repeat(n - 1), b"250 y\r\n".to_vec()].concat();
        assert_eq!(complete(&many(MAX_LINES)).lines.len(), MAX_LINES);
        assert!(parse(&many(MAX_LINES + 1)).unwrap_err().contains("more than 64 lines"));
        assert!(parse(&b"250-x\r\n".repeat(MAX_LINES + 1)).unwrap_err().contains("more than 64 lines"));
    }

    #[test]
    fn text_is_printable_and_quotes_are_bounded() {
        let r = complete(b"554 no\x1b[31m\x00 \xff\r\n");
        assert!(!r.lines[0].chars().any(char::is_control), "{:?}", r.lines);
        let long = [b"554 ".to_vec(), vec![b'x'; 400], b"\r\n".to_vec()].concat();
        let q = complete(&long).quote();
        assert_eq!(q.chars().count(), MAX_QUOTE);
        assert!(q.starts_with("554 xxx") && q.ends_with("..."));
    }
}
