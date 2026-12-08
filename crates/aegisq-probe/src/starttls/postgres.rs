//! PostgreSQL SSL negotiation (protocol 3.0, "SSL Session Encryption").
//!
//! On each connection the probe sends exactly [`SSL_REQUEST`] and reads the
//! server's one-byte answer: `S` lets TLS start; `N` (SSL not available) and
//! an ErrorResponse (`E`, from a server that predates SSL negotiation) are
//! refusals; anything else is an error. The answer is never parsed further,
//! and that request is the only plaintext the probe ever sends: no startup
//! message, no user or database name, no password.

use super::{read_message, Plaintext, StarttlsError};
use std::time::Duration;

/// The SSLRequest: an Int32 length of 8 and the Int32 code 80877103
/// (`1234 << 16 | 5679`), both big-endian.
pub const SSL_REQUEST: &[u8] = &[0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f];

/// The server's answer to the SSLRequest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// `S`: the server is willing to start TLS.
    Ssl,
    /// `N`: the server does not offer SSL.
    NoSsl,
    /// `E`: an ErrorResponse, not read further.
    Error,
}

/// Parse the answer at the start of `buf`. `S` must be the whole answer
/// (anything after it would be read as TLS); after `N` or `E` the rest of
/// what arrived is taken with it and ignored, since the connection is not
/// used again. `Ok(None)` means nothing has arrived yet.
pub fn parse_answer(buf: &[u8]) -> Result<Option<(Answer, usize)>, StarttlsError> {
    match buf.first() {
        None => Ok(None),
        Some(b'S') => Ok(Some((Answer::Ssl, 1))),
        Some(b'N') => Ok(Some((Answer::NoSsl, buf.len()))),
        Some(b'E') => Ok(Some((Answer::Error, buf.len()))),
        Some(b) => Err(StarttlsError::Malformed(format!("malformed PostgreSQL response: expected 'S' or 'N', got 0x{b:02x}"))),
    }
}

/// Run the PostgreSQL exchange up to the point where TLS starts. The answer
/// must arrive within `timeout`.
pub fn starttls<P: Plaintext>(s: &mut P, timeout: Duration) -> Result<(), StarttlsError> {
    s.write_all(SSL_REQUEST)?;
    s.flush()?;
    match read_message(s, timeout, parse_answer)? {
        Answer::Ssl => Ok(()),
        Answer::NoSsl => Err(StarttlsError::Refused("the server answered 'N' (SSL is not available)".into())),
        Answer::Error => Err(StarttlsError::Refused("the server answered with an error message ('E') instead of 'S' or 'N'".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fuzz::ScriptedServer;

    fn run(reply: &[u8], chunk: usize) -> (Result<(), String>, Vec<u8>) {
        let mut s = ScriptedServer::binary(vec![&b""[..], reply], chunk);
        let r = starttls(&mut s, Duration::from_secs(1)).map_err(|e| e.to_string());
        (r, s.sent)
    }

    #[test]
    fn the_request_is_an_ssl_request() {
        assert_eq!(SSL_REQUEST.len(), 8);
        assert_eq!(u32::from_be_bytes(SSL_REQUEST[..4].try_into().unwrap()), 8);
        assert_eq!(u32::from_be_bytes(SSL_REQUEST[4..].try_into().unwrap()), (1234 << 16) | 5679);
    }

    #[test]
    fn answers() {
        assert_eq!(parse_answer(b"").unwrap(), None);
        assert_eq!(parse_answer(b"S").unwrap(), Some((Answer::Ssl, 1)));
        assert_eq!(parse_answer(b"S\x16").unwrap(), Some((Answer::Ssl, 1)));
        assert_eq!(parse_answer(b"N").unwrap(), Some((Answer::NoSsl, 1)));
        assert_eq!(parse_answer(b"E\x00\x00\x00\x05x").unwrap(), Some((Answer::Error, 6)));
        let e = parse_answer(b"s").unwrap_err().to_string();
        assert_eq!(e, "STARTTLS failed: malformed PostgreSQL response: expected 'S' or 'N', got 0x73");
    }

    #[test]
    fn exchanges_send_only_the_request() {
        let both = |r: Result<(), &str>| r.map_err(str::to_string);
        for (reply, chunk, expected) in [
            (&b"S"[..], 1, both(Ok(()))),
            (b"N", 1, both(Err("STARTTLS refused: the server answered 'N' (SSL is not available)"))),
            (b"Nmore", 512, both(Err("STARTTLS refused: the server answered 'N' (SSL is not available)"))),
            (
                b"E\x00\x00\x00\x04",
                512,
                both(Err("STARTTLS refused: the server answered with an error message ('E') instead of 'S' or 'N'")),
            ),
            (b"S\x16\x03\x01", 512, both(Err("STARTTLS failed: unexpected data after the server's reply"))),
            (b"", 512, both(Err("STARTTLS failed: connection closed before the reply was complete"))),
            (b"\x00", 512, both(Err("STARTTLS failed: malformed PostgreSQL response: expected 'S' or 'N', got 0x00"))),
        ] {
            let (r, sent) = run(reply, chunk);
            assert_eq!(r, expected, "{reply:02x?}");
            assert_eq!(sent, SSL_REQUEST);
        }
    }
}
