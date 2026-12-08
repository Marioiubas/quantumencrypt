//! SMTP STARTTLS (RFC 3207).
//!
//! On each connection the probe reads the server's greeting, sends exactly
//! [`EHLO`], reads the EHLO reply, and, only if the server advertises the
//! `STARTTLS` extension, sends exactly [`STARTTLS`] and waits for a `220`
//! reply. Those two lines are the only plaintext bytes it ever sends. Any
//! other reply ends the exchange with an error naming what the server said.

use super::{read_reply, Plaintext, StarttlsError};
use std::time::Duration;

/// The probe's EHLO command; `aegisq-probe` is the fixed client name.
pub const EHLO: &[u8] = b"EHLO aegisq-probe\r\n";
/// The STARTTLS command.
pub const STARTTLS: &[u8] = b"STARTTLS\r\n";

fn refused(why: String) -> StarttlsError {
    StarttlsError::Refused(why)
}

/// Whether an EHLO reply advertises STARTTLS: the first word of any line
/// after the first (which names the server), in any case (RFC 5321 §4.1.1.1).
pub fn advertises_starttls(lines: &[String]) -> bool {
    lines.iter().skip(1).any(|l| l.split_ascii_whitespace().next().is_some_and(|k| k.eq_ignore_ascii_case("STARTTLS")))
}

/// Run the SMTP exchange up to the point where TLS starts. Each reply must
/// arrive whole within `timeout`.
pub fn starttls<P: Plaintext>(s: &mut P, timeout: Duration) -> Result<(), StarttlsError> {
    let greeting = read_reply(s, timeout)?;
    if greeting.code != 220 {
        return Err(refused(format!("the server greeted with {}", greeting.quote())));
    }
    s.write_all(EHLO)?;
    s.flush()?;
    let ehlo = read_reply(s, timeout)?;
    if ehlo.code != 250 {
        return Err(refused(format!("EHLO was answered {}", ehlo.quote())));
    }
    if !advertises_starttls(&ehlo.lines) {
        return Err(refused("not advertised in the EHLO reply".into()));
    }
    s.write_all(STARTTLS)?;
    s.flush()?;
    let ready = read_reply(s, timeout)?;
    if ready.code != 220 {
        return Err(refused(format!("the server answered {}", ready.quote())));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fuzz::ScriptedServer;

    fn run(replies: &[&[u8]]) -> (Result<(), String>, Vec<u8>) {
        let mut s = ScriptedServer::new(replies.to_vec(), 7);
        let r = starttls(&mut s, Duration::from_secs(1)).map_err(|e| e.to_string());
        (r, s.sent)
    }

    const GREETING: &[u8] = b"220 mx.example ESMTP\r\n";
    const EHLO_OK: &[u8] = b"250-mx.example\r\n250-SIZE 1000\r\n250 STARTTLS\r\n";

    #[test]
    fn advertised_keywords() {
        let l = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(advertises_starttls(&l(&["mx", "PIPELINING", "starttls"])));
        assert!(advertises_starttls(&l(&["mx", "STARTTLS extra"])));
        assert!(!advertises_starttls(&l(&["STARTTLS"])), "the first line names the server");
        assert!(!advertises_starttls(&l(&["mx", "XSTARTTLS", "SIZE STARTTLS"])));
    }

    #[test]
    fn a_full_exchange_sends_exactly_two_lines() {
        let (r, sent) = run(&[GREETING, EHLO_OK, b"220 go ahead\r\n"]);
        assert_eq!(r, Ok(()));
        assert_eq!(sent, [EHLO, STARTTLS].concat());
    }

    #[test]
    fn refusals_name_what_the_server_said() {
        let both = [EHLO, STARTTLS].concat();
        /// The server's replies, what the client sent, and the error.
        type Case<'a> = (Vec<&'a [u8]>, &'a [u8], &'a str);
        let cases: Vec<Case> = vec![
            (vec![b"421 4.3.2 shutting down\r\n"], b"", "STARTTLS refused: the server greeted with 421 4.3.2 shutting down"),
            (vec![GREETING, b"500 what\r\n"], EHLO, "STARTTLS refused: EHLO was answered 500 what"),
            (vec![GREETING, b"250-mx\r\n250 SIZE 1\r\n"], EHLO, "STARTTLS refused: not advertised in the EHLO reply"),
            (vec![GREETING, EHLO_OK, b"454 4.7.0 not now\r\n"], &both, "STARTTLS refused: the server answered 454 4.7.0 not now"),
            (vec![GREETING, EHLO_OK], &both, "STARTTLS failed: connection closed before the reply was complete"),
            (vec![GREETING, EHLO_OK, b"220 go\r\n\x16\x03"], &both, "STARTTLS failed: unexpected data after the server's reply"),
        ];
        for (replies, sent, err) in cases {
            let (r, s) = run(&replies);
            assert_eq!(r.unwrap_err(), err);
            assert_eq!(s, sent, "{err}");
        }
    }
}
