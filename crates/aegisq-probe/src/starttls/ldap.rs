//! LDAP StartTLS (RFC 4511 §4.14, RFC 4513 §3).
//!
//! On each connection the probe sends exactly [`REQUEST`], an ExtendedRequest
//! for the StartTLS OID, and reads one LDAPMessage back with a bounded BER
//! parser ([`parse_response`]). Only an ExtendedResponse to message ID 1 with
//! result code 0 (success) lets TLS start. That request is the only plaintext
//! the probe ever sends: no bind, no search, no unbind.
//!
//! The parser reads what it needs to decide and no more: the message ID, the
//! operation's tag and the ExtendedResponse's result code, matched DN and
//! diagnostic message (the last only to quote it). Every other element is
//! checked to fit inside its parent and skipped, never descended into, so
//! nesting is at most [`MAX_DEPTH`] levels deep whatever the server sends.
//! The whole message is at most [`MAX_RESPONSE`] bytes; lengths must be
//! definite (RFC 4511 §5.1) and at most four bytes long; high tag numbers,
//! which LDAP does not use, are refused.

use super::{quote_text, read_message, Plaintext, StarttlsError};
use std::time::Duration;

/// The StartTLS ExtendedRequest: `LDAPMessage { messageID 1,
/// [APPLICATION 23] { requestName [0] "1.3.6.1.4.1.1466.20037" } }`, in BER
/// with short-form definite lengths (31 bytes).
pub const REQUEST: &[u8] = b"\x30\x1d\x02\x01\x01\x77\x18\x80\x161.3.6.1.4.1.1466.20037";
/// The message ID [`REQUEST`] carries.
pub const MESSAGE_ID: u32 = 1;
/// Longest response accepted, in bytes, the outer header included.
pub const MAX_RESPONSE: usize = 8192;
/// Deepest nesting the parser reads: the LDAPMessage (1) and the
/// ExtendedResponse inside it (2).
pub const MAX_DEPTH: usize = 2;

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const ENUMERATED: u8 = 0x0a;
const OCTET_STRING: u8 = 0x04;
/// `[APPLICATION 24]`, constructed.
const EXTENDED_RESPONSE: u8 = 0x78;
/// `controls [0]` of an LDAPMessage, constructed.
const CONTROLS: u8 = 0xa0;
/// `referral [3]`, `responseName [10]` and `responseValue [11]` of an
/// ExtendedResponse.
const OPTIONAL_FIELDS: [u8; 3] = [0xa3, 0x8a, 0x8b];

/// What the parser keeps of an LDAP response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub message_id: u32,
    pub result_code: u32,
    /// The diagnostic message, printable and bounded.
    pub diagnostic: String,
}

impl Response {
    /// The result code, its name when it is a common one, and the diagnostic
    /// message, for an error message.
    pub fn quote(&self) -> String {
        let mut q = self.result_code.to_string();
        if let Some(name) = result_name(self.result_code) {
            q.push_str(&format!(" ({name})"));
        }
        if !self.diagnostic.is_empty() {
            q.push_str(": ");
            q.push_str(&self.diagnostic);
        }
        q
    }
}

/// Names of the result codes a StartTLS request may plausibly meet
/// (RFC 4511 Appendix A).
fn result_name(code: u32) -> Option<&'static str> {
    Some(match code {
        0 => "success",
        1 => "operationsError",
        2 => "protocolError",
        3 => "timeLimitExceeded",
        7 => "authMethodNotSupported",
        8 => "strongerAuthRequired",
        11 => "adminLimitExceeded",
        12 => "unavailableCriticalExtension",
        13 => "confidentialityRequired",
        51 => "busy",
        52 => "unavailable",
        53 => "unwillingToPerform",
        80 => "other",
        _ => return None,
    })
}

fn malformed(why: &str) -> StarttlsError {
    StarttlsError::Malformed(format!("malformed LDAP response: {why}"))
}

/// The header of the element at the start of `buf`: its tag, the length of
/// the header and the length of the value. `Ok(None)` means the header is
/// not complete yet.
fn header(buf: &[u8]) -> Result<Option<(u8, usize, usize)>, StarttlsError> {
    let Some(&tag) = buf.first() else { return Ok(None) };
    if tag & 0x1f == 0x1f {
        return Err(malformed("an element has a high tag number, which LDAP does not use"));
    }
    let Some(&first) = buf.get(1) else { return Ok(None) };
    if first < 0x80 {
        return Ok(Some((tag, 2, usize::from(first))));
    }
    let n = usize::from(first & 0x7f);
    if n == 0 {
        return Err(malformed("an element has an indefinite length (LDAP requires definite lengths)"));
    }
    if n > 4 {
        return Err(malformed(&format!("an element's length takes {n} bytes (at most 4 are accepted)")));
    }
    let Some(bytes) = buf.get(2..2 + n) else { return Ok(None) };
    let len = bytes.iter().fold(0u64, |l, &b| (l << 8) | u64::from(b));
    // Anything that does not fit a usize is far beyond MAX_RESPONSE anyway.
    Ok(Some((tag, 2 + n, usize::try_from(len).unwrap_or(usize::MAX))))
}

/// The elements of a constructed value, each of which must lie wholly
/// inside it. Their own contents are not parsed.
fn elements(mut body: &[u8]) -> Result<Vec<(u8, &[u8])>, StarttlsError> {
    let overrun = || malformed("an element overruns the element that holds it");
    let mut out = Vec::new();
    while !body.is_empty() {
        let (tag, head, len) = header(body)?.ok_or_else(overrun)?;
        let value = body.get(head..).and_then(|v| v.get(..len)).ok_or_else(overrun)?;
        out.push((tag, value));
        body = &body[head + len..];
    }
    Ok(out)
}

/// A non-negative INTEGER or ENUMERATED value of one to four bytes.
fn unsigned(what: &str, v: &[u8]) -> Result<u32, StarttlsError> {
    if v.is_empty() || v.len() > 4 || v[0] & 0x80 != 0 {
        return Err(malformed(&format!("the {what} is not a number from 0 to 2147483647")));
    }
    Ok(v.iter().fold(0u32, |n, &b| (n << 8) | u32::from(b)))
}

/// Parse one LDAPMessage holding an ExtendedResponse from the start of `buf`.
/// `Ok(None)` means more bytes are needed, and is never the answer for more
/// than [`MAX_RESPONSE`] bytes; `Ok(Some((response, used)))` means a complete
/// message took `used` bytes. A first byte that cannot start an LDAPMessage,
/// and a length beyond the bound, fail as soon as they arrive; the rest of
/// the structure is checked once the whole message is there.
pub fn parse_response(buf: &[u8]) -> Result<Option<(Response, usize)>, StarttlsError> {
    if buf.first().is_some_and(|&t| t != SEQUENCE) {
        return Err(malformed("the reply does not start with an LDAPMessage (a SEQUENCE)"));
    }
    let Some((_, head, len)) = header(buf)? else { return Ok(None) };
    if len > MAX_RESPONSE - head {
        return Err(malformed(&format!("the message is longer than {MAX_RESPONSE} bytes")));
    }
    let total = head + len;
    let Some(body) = buf.get(head..total) else { return Ok(None) };

    // Depth 1: the LDAPMessage.
    let message = elements(body)?;
    let [(id_tag, id), (op_tag, op), rest @ ..] = message.as_slice() else {
        return Err(malformed("the LDAPMessage lacks a message ID or an operation"));
    };
    if *id_tag != INTEGER {
        return Err(malformed("the message ID is not an INTEGER"));
    }
    let message_id = unsigned("message ID", id)?;
    if *op_tag != EXTENDED_RESPONSE {
        return Err(malformed(&format!("the operation is not an ExtendedResponse (tag 0x{op_tag:02x})")));
    }
    if rest.len() > 1 || rest.iter().any(|(t, _)| *t != CONTROLS) {
        return Err(malformed("unexpected elements after the operation"));
    }

    // Depth 2: the ExtendedResponse.
    let fields = elements(op)?;
    let [(code_tag, code), (dn_tag, _), (diag_tag, diagnostic), rest @ ..] = fields.as_slice() else {
        return Err(malformed("the ExtendedResponse lacks its result code, matched DN or diagnostic message"));
    };
    if *code_tag != ENUMERATED {
        return Err(malformed("the result code is not an ENUMERATED"));
    }
    let result_code = unsigned("result code", code)?;
    if *dn_tag != OCTET_STRING || *diag_tag != OCTET_STRING {
        return Err(malformed("the matched DN or diagnostic message is not an OCTET STRING"));
    }
    if rest.iter().any(|(t, _)| !OPTIONAL_FIELDS.contains(t)) {
        return Err(malformed("unexpected elements in the ExtendedResponse"));
    }
    Ok(Some((Response { message_id, result_code, diagnostic: quote_text(diagnostic) }, total)))
}

/// Run the LDAP exchange up to the point where TLS starts. The response must
/// arrive whole within `timeout`.
pub fn starttls<P: Plaintext>(s: &mut P, timeout: Duration) -> Result<(), StarttlsError> {
    s.write_all(REQUEST)?;
    s.flush()?;
    let r = read_message(s, timeout, parse_response)?;
    if r.message_id == 0 {
        // A notice of disconnection (RFC 4511 §4.4.1) or another unsolicited
        // notification.
        return Err(StarttlsError::Refused(format!("the server sent an unsolicited notification: result code {}", r.quote())));
    }
    if r.message_id != MESSAGE_ID {
        return Err(malformed(&format!("a response to message ID {}, not to the StartTLS request ({MESSAGE_ID})", r.message_id)));
    }
    if r.result_code != 0 {
        return Err(StarttlsError::Refused(format!("the server answered result code {}", r.quote())));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fuzz::ScriptedServer;

    const SUCCESS: &[u8] = b"\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x00\x04\x00\x04\x00";

    fn parse(b: &[u8]) -> Result<Option<(Response, usize)>, String> {
        parse_response(b).map_err(|e| e.to_string())
    }

    fn response(id: u32, code: u32, diagnostic: &str) -> Response {
        Response { message_id: id, result_code: code, diagnostic: diagnostic.into() }
    }

    fn run(reply: &[u8], chunk: usize) -> (Result<(), String>, Vec<u8>) {
        let mut s = ScriptedServer::binary(vec![&b""[..], reply], chunk);
        let r = starttls(&mut s, Duration::from_secs(1)).map_err(|e| e.to_string());
        (r, s.sent)
    }

    /// The request decodes as the documented LDAPMessage.
    #[test]
    fn the_request_is_a_starttls_extended_request() {
        let (tag, head, len) = header(REQUEST).unwrap().unwrap();
        assert_eq!((tag, head + len), (SEQUENCE, REQUEST.len()));
        let message = elements(&REQUEST[head..]).unwrap();
        assert_eq!(message.len(), 2);
        assert_eq!(message[0], (INTEGER, &[1u8][..]));
        assert_eq!(message[1].0, 0x77, "[APPLICATION 23], an ExtendedRequest");
        let op = elements(message[1].1).unwrap();
        assert_eq!(op, [(0x80, &b"1.3.6.1.4.1.1466.20037"[..])], "requestName [0], and no requestValue");
    }

    #[test]
    fn success_and_refusal_responses() {
        assert_eq!(parse(SUCCESS).unwrap(), Some((response(1, 0, ""), SUCCESS.len())));
        // OpenLDAP names the OID in responseName; controls may follow.
        let named = b"\x30\x24\x02\x01\x01\x78\x1f\x0a\x01\x00\x04\x00\x04\x00\x8a\x161.3.6.1.4.1.1466.20037";
        assert_eq!(parse(named).unwrap().unwrap().0, response(1, 0, ""));
        let controls = b"\x30\x0e\x02\x01\x01\x78\x07\x0a\x01\x00\x04\x00\x04\x00\xa0\x00";
        assert_eq!(parse(controls).unwrap().unwrap().0, response(1, 0, ""));
        // Four-byte long-form lengths (Active Directory) and a two-byte code.
        let long = b"\x30\x84\x00\x00\x00\x15\x02\x01\x01\x78\x84\x00\x00\x00\x0c\x0a\x02\x00\x35\x04\x00\x04\x04busy";
        let r = parse(long).unwrap().unwrap();
        assert_eq!(r, (response(1, 53, "busy"), long.len()));
        assert_eq!(r.0.quote(), "53 (unwillingToPerform): busy");
        assert_eq!(response(0, 4096, "").quote(), "4096");
        // Bytes after the message are left for the caller.
        assert_eq!(parse(&[SUCCESS, b"\x16"].concat()).unwrap().unwrap().1, SUCCESS.len());
    }

    #[test]
    fn incomplete_responses_ask_for_more() {
        for n in 0..SUCCESS.len() {
            assert_eq!(parse(&SUCCESS[..n]).unwrap(), None, "{n} bytes");
        }
        assert_eq!(parse(b"\x30\x84\x00\x00").unwrap(), None);
        // The largest message accepted, short of its last byte.
        let max = [b"\x30\x82\x1f\xfc".to_vec(), vec![0; MAX_RESPONSE - 5]].concat();
        assert_eq!(parse(&max).unwrap(), None);
    }

    #[test]
    fn malformed_responses_fail() {
        for (b, why) in [
            (&b"HTTP/1.1 400"[..], "does not start with an LDAPMessage"),
            (b"\x31", "does not start with an LDAPMessage"),
            (b"\x30\x80", "indefinite length"),
            (b"\x30\x85\x00", "takes 5 bytes"),
            (b"\x30\x82\x20\x00", "longer than 8192 bytes"),
            (b"\x30\x84\xff\xff\xff\xff", "longer than 8192 bytes"),
            (b"\x30\x03\x02\x01\x01", "lacks a message ID or an operation"),
            (b"\x30\x05\x02\x01\x01\x78\x07", "overruns"),
            (b"\x30\x04\x02\x01\x01\x1f", "high tag number"),
            (b"\x30\x05\x04\x01\x01\x78\x00", "message ID is not an INTEGER"),
            (b"\x30\x04\x02\x00\x78\x00", "message ID is not a number"),
            (b"\x30\x05\x02\x01\xff\x78\x00", "message ID is not a number"),
            (b"\x30\x09\x02\x05\x00\x00\x00\x00\x01\x78\x00", "message ID is not a number"),
            (b"\x30\x05\x02\x01\x01\x65\x00", "not an ExtendedResponse (tag 0x65)"),
            (b"\x30\x05\x02\x01\x01\x78\x00", "lacks its result code"),
            (b"\x30\x0c\x02\x01\x01\x78\x07\x02\x01\x00\x04\x00\x04\x00", "result code is not an ENUMERATED"),
            (b"\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x80\x04\x00\x04\x00", "result code is not a number"),
            (b"\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x00\x30\x00\x04\x00", "not an OCTET STRING"),
            (b"\x30\x0e\x02\x01\x01\x78\x09\x0a\x01\x00\x04\x00\x04\x00\x04\x00", "unexpected elements in the ExtendedResponse"),
            (b"\x30\x0e\x02\x01\x01\x78\x07\x0a\x01\x00\x04\x00\x04\x00\x04\x00", "unexpected elements after the operation"),
        ] {
            let e = parse(b).unwrap_err();
            assert!(e.starts_with("STARTTLS failed: malformed LDAP response: ") && e.contains(why), "{b:02x?}: {e}");
        }
    }

    /// One element with a four-byte long-form length.
    fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        [vec![tag, 0x84], (value.len() as u32).to_be_bytes().to_vec(), value.to_vec()].concat()
    }

    /// Nested elements of any depth are skipped whole, never descended into:
    /// a responseValue of 1400 nested SEQUENCEs, cut short so that their
    /// lengths are inconsistent, parses, and a nest where the message ID
    /// belongs fails on its tag.
    #[test]
    fn nesting_is_not_followed() {
        let nested = (0..1400).fold(Vec::new(), |inner, _| tlv(SEQUENCE, &inner));
        let value = &nested[..MAX_RESPONSE - 40];
        let op = [&b"\x0a\x01\x00\x04\x00\x04\x00"[..], &tlv(0x8b, value)].concat();
        let msg = tlv(SEQUENCE, &[&b"\x02\x01\x01"[..], &tlv(EXTENDED_RESPONSE, &op)].concat());
        assert!(msg.len() <= MAX_RESPONSE, "{}", msg.len());
        assert_eq!(parse(&msg).unwrap(), Some((response(1, 0, ""), msg.len())));

        let msg = tlv(SEQUENCE, &[&nested[..MAX_RESPONSE - 20], &b"\x78\x00"[..]].concat());
        let e = parse(&msg).unwrap_err();
        assert!(e.contains("overruns") || e.contains("message ID is not an INTEGER"), "{e}");
    }

    #[test]
    fn the_diagnostic_is_printable_and_bounded() {
        let diag = [b"no\x1b[31m\x00 \xff".to_vec(), vec![b'x'; 300]].concat();
        let mut op = vec![0x0a, 0x01, 0x02, 0x04, 0x00, 0x04, 0x82];
        op.extend((diag.len() as u16).to_be_bytes());
        op.extend(&diag);
        let mut msg = vec![0x02, 0x01, 0x01, 0x78, 0x82];
        msg.extend((op.len() as u16).to_be_bytes());
        msg.extend(op);
        let mut all = vec![0x30, 0x82];
        all.extend((msg.len() as u16).to_be_bytes());
        all.extend(msg);
        let r = parse(&all).unwrap().unwrap().0;
        assert!(!r.diagnostic.chars().any(char::is_control), "{:?}", r.diagnostic);
        assert_eq!(r.diagnostic.chars().count(), super::super::MAX_QUOTE);
        assert!(r.quote().starts_with("2 (protocolError): no"));
    }

    #[test]
    fn a_full_exchange_sends_only_the_request() {
        for chunk in [1, 3, 512] {
            assert_eq!(run(SUCCESS, chunk), (Ok(()), REQUEST.to_vec()), "chunk {chunk}");
        }
    }

    #[test]
    fn refusals_and_failures_name_what_the_server_said() {
        let cases: Vec<(&[u8], &str)> = vec![
            (
                b"\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x34\x04\x00\x04\x00",
                "STARTTLS refused: the server answered result code 52 (unavailable)",
            ),
            (
                b"\x30\x0c\x02\x01\x00\x78\x07\x0a\x01\x34\x04\x00\x04\x00",
                "STARTTLS refused: the server sent an unsolicited notification: result code 52 (unavailable)",
            ),
            (
                b"\x30\x0c\x02\x01\x07\x78\x07\x0a\x01\x00\x04\x00\x04\x00",
                "STARTTLS failed: malformed LDAP response: a response to message ID 7, not to the StartTLS request (1)",
            ),
            (&SUCCESS[..9], "STARTTLS failed: connection closed before the reply was complete"),
            (
                b"\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x00\x04\x00\x04\x00\x16\x03",
                "STARTTLS failed: unexpected data after the server's reply",
            ),
        ];
        for (reply, err) in cases {
            let (r, sent) = run(reply, 512);
            assert_eq!(r.unwrap_err(), err);
            assert_eq!(sent, REQUEST);
        }
    }
}
