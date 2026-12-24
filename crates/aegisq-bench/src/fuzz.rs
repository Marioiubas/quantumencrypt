//! Fuzz entry points (not part of the library API).
//!
//! Each function takes arbitrary bytes, runs one parser of untrusted input
//! and checks the invariants that must hold for every input; a violation
//! panics, which libFuzzer reports as a crash. The cargo-fuzz targets in
//! `fuzz/` call these, and `crates/aegisq-cli/tests/fuzz_corpus.rs` replays
//! the committed corpora through them on stable Rust.

use crate::acvp::{Case, VectorSet};
use crate::kat::{self, Verdict};
use crate::provider::{Answer, DsaInterface, DsaParam, KemParam, Provider, SignInput, SlhInterface, SlhParam, SlhVerifyInput};
use crate::providers::external;

/// A provider that supports nothing: every operation answers *unsupported*
/// (the [`Provider`] defaults). It runs the harness's own handling of a
/// vector set (parameter sets, fields, hex) without any cryptography.
struct Unsupported;

impl Provider for Unsupported {
    fn name(&self) -> &str {
        "fuzz-unsupported"
    }
    fn about(&self) -> &str {
        "supports no operation"
    }
}

/// `VectorSet::from_json` (an ACVP `internalProjection.json`, as `bench kat
/// --vectors` reads from a directory), every field accessor on every case,
/// and a known-answer run against a provider that supports nothing. Such a
/// run has one result per case and never a pass: "cannot test" is never
/// reported as "passed".
pub fn fuzz_acvp(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else { return };
    let Ok(set) = VectorSet::from_json(text) else { return };
    let _ = set.label();
    for g in &set.groups {
        for t in &g.tests {
            let c = Case(t);
            let _ = c.tc_id();
            for key in t.keys() {
                let _ = c.hex(key);
                let _ = c.hex_or_empty(key);
                let _ = c.flag(key);
                let _ = c.text(key);
            }
        }
    }
    let cases = set.cases();
    let report = kat::run(&[("fuzz".into(), set)], &[&Unsupported]);
    assert_eq!(report.results.len(), cases, "one result per case");
    assert!(report.results.iter().all(|r| r.verdict != Verdict::Pass), "a pass from a provider that supports nothing");
    let _ = report.to_json();
    let _ = crate::text::render(&report);
}

/// Text from an out-of-process provider as it reaches a report: no control
/// or invisible characters, and at most `max_chars` characters.
fn printable(what: &str, s: &str, max_chars: usize) {
    assert!(!s.chars().any(aegisq_core::untrusted::is_unsafe_char), "{what} has control or invisible characters: {s:?}");
    assert!(s.chars().count() <= max_chars, "{what} is longer than {max_chars} characters: {s:?}");
}

/// The id a response line claims to answer, read apart from the parser.
fn claimed_id(line: &str) -> Option<u64> {
    serde_json::from_str::<serde_json::Value>(line).ok()?.get("id")?.as_u64()
}

/// One request and the line that answered it.
struct Exchange {
    request_id: u64,
    reply_id: Option<u64>,
}

/// A transport that answers each request with the next line read from the
/// fuzz input (or with the error reading it gave), and logs the exchange.
struct Replay {
    lines: std::collections::VecDeque<Result<Vec<u8>, String>>,
    log: std::sync::Arc<std::sync::Mutex<Vec<Exchange>>>,
}

impl external::Transport for Replay {
    fn exchange(&mut self, request: &str) -> Result<String, String> {
        let request: serde_json::Value = serde_json::from_str(request).expect("requests are JSON");
        let request_id = request["id"].as_u64().expect("requests have an id");
        let line = self.lines.pop_front().unwrap_or_else(|| Err("the provider closed its output".into()));
        let reply = line.and_then(|l| String::from_utf8(l).map_err(|_| "malformed response: the line is not UTF-8".into()));
        let reply_id = reply.as_deref().ok().and_then(claimed_id);
        self.log.lock().unwrap().push(Exchange { request_id, reply_id });
        reply
    }
}

/// Check the text an answer carries to a report, if any; true when the
/// answer is a failure.
fn failed<T>(a: Answer<T>) -> bool {
    match a {
        Answer::Value(_) => false,
        Answer::Rejected(e) => {
            printable("a rejection", &e, external::MAX_TEXT + 1);
            false
        }
        Answer::Unsupported(why) => {
            printable("an unsupported reason", &why, external::MAX_TEXT + 1);
            false
        }
        // An error from reading or parsing a line, cleaned to twice the text
        // cap, behind at most two fixed prefixes.
        Answer::Failed(e) => {
            printable("a failure", &e, 2 * external::MAX_TEXT + 1 + 120);
            true
        }
    }
}

/// The out-of-process provider protocol (`bench kat --provider-cmd`), on the
/// lines a provider might write: `read_line` with its size cap, then
/// `parse_reply` on each line, then a whole session (`External`: the
/// handshake and a few operations) answered by those lines in turn. The first
/// byte sets the line cap (16 to 4096 bytes). `read_line` never returns more
/// than the cap or a newline; a reply is accepted only for the request id it
/// names, so a line answering another request (or naming none) fails its
/// case and stops the provider; the provider's name is `external:` and
/// 1 to 40 of `[A-Za-z0-9._-]`; every text that reaches a report has no
/// control characters and is bounded.
pub fn fuzz_external_reply(data: &[u8]) {
    let Some((&cap, rest)) = data.split_first() else { return };
    let max = 16 * (usize::from(cap) + 1);
    // A small buffer, so lines span several reads.
    let mut reader = std::io::BufReader::with_capacity(7, rest);
    let mut lines = std::collections::VecDeque::new();
    while lines.len() < 64 {
        match external::read_line(&mut reader, max) {
            Ok(Some(line)) => {
                assert!(line.len() <= max, "read_line returned {} bytes, more than its cap of {max}", line.len());
                assert!(!line.contains(&b'\n'), "read_line returned a newline");
                lines.push_back(Ok(line));
            }
            Ok(None) => break,
            Err(e) => {
                printable("a read error", &e, 200);
                lines.push_back(Err(e));
                break;
            }
        }
    }

    for (id, line) in (0u64..).zip(&lines) {
        let Some(line) = line.as_ref().ok().and_then(|l| std::str::from_utf8(l).ok()) else { continue };
        if let Ok(reply) = external::parse_reply(line, id) {
            assert_eq!(claimed_id(line), Some(id), "a reply to another request was accepted: {line:?}");
            match reply {
                external::Reply::Ok(_) => {}
                external::Reply::Unsupported(t) | external::Reply::Error(t) => printable("a reply's text", &t, external::MAX_TEXT + 1),
            }
        }
    }

    let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let replay = Replay { lines, log: std::sync::Arc::clone(&log) };
    let ext = external::External::with_transport("fuzz helper\u{1b}[31m", Box::new(replay));
    let name = ext.name().strip_prefix("external:").expect("an external provider's name starts with external:");
    assert!(
        (1..=external::MAX_NAME).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
        "provider name {name:?}"
    );
    printable("the about line", ext.about(), external::MAX_TEXT + 1 + " (out-of-process)".len());

    let (bytes, sig) = (&[7u8; 4][..], &[9u8; 8][..]);
    let mut stopped = ext.stopped().is_some();
    let mut seen = log.lock().unwrap().len();
    if let Some(hello) = log.lock().unwrap().first() {
        if hello.reply_id != Some(0) {
            assert!(stopped, "a handshake reply naming request {:?} was accepted", hello.reply_id);
        }
    }
    for round in 0..8 {
        let is_failure = match round % 4 {
            0 => failed(ext.ml_kem_keygen(KemParam::MlKem768, bytes, bytes)),
            1 => failed(ext.ml_kem_accepts_ek(KemParam::MlKem512, bytes)),
            2 => {
                let i = SignInput { sk: bytes, interface: DsaInterface::External, message: bytes, context: b"", rnd: None, pre_hash: None };
                failed(ext.ml_dsa_sign(DsaParam::MlDsa44, &i))
            }
            _ => {
                let i = SlhVerifyInput {
                    pk: bytes,
                    interface: SlhInterface::Internal,
                    message: bytes,
                    context: b"",
                    signature: sig,
                    pre_hash: Some("SHA2-256"),
                };
                failed(ext.slh_dsa_verify(SlhParam::Sha2_128s, &i))
            }
        };
        let exchanges = log.lock().unwrap();
        if stopped {
            assert!(is_failure, "a stopped provider answered");
            assert_eq!(exchanges.len(), seen, "a stopped provider was sent a request");
        }
        if exchanges.len() > seen {
            let x = &exchanges[seen];
            assert_eq!(x.request_id, seen as u64, "request ids count the requests sent");
            if x.reply_id != Some(x.request_id) {
                assert!(is_failure, "a reply naming request {:?} was accepted for request {}", x.reply_id, x.request_id);
            }
        }
        seen = exchanges.len();
        drop(exchanges);
        stopped = ext.stopped().is_some();
        if let Some(why) = ext.stopped() {
            printable("why the provider stopped", &why, 2 * external::MAX_TEXT + 1 + 120);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_point_accepts_empty_and_arbitrary_input() {
        for data in [&b""[..], b"\xff", b"{}", br#"{"algorithm":"ML-KEM","mode":"keyGen","revision":"FIPS203","testGroups":[]}"#] {
            fuzz_acvp(data);
            fuzz_external_reply(data);
        }
    }

    #[test]
    fn a_well_behaved_session_and_a_wrong_id_hold_the_invariants() {
        let session = concat!(
            "\u{ff}",
            r#"{"id":0,"ok":true,"outputs":{"name":"go-mlkem","about":"Go crypto/mlkem"}}"#,
            "\n",
            r#"{"id":1,"ok":true,"outputs":{"ek":"00","dk":"01"}}"#,
            "\n",
            r#"{"id":2,"unsupported":true,"reason":"no ML-KEM-512\u001b[2J"}"#,
            "\r\n",
            r#"{"id":3,"error":"bad key"}"#,
            "\n",
            r#"{"id":5,"ok":true,"outputs":{"valid":true}}"#,
            "\n",
        );
        fuzz_external_reply(session.as_bytes());
        // A line longer than the cap (16 bytes for a first byte of 0).
        fuzz_external_reply(b"\x00{\"id\":0,\"ok\":true,\"outputs\":{}}\n");
    }

    #[test]
    fn embedded_sets_run_without_a_pass() {
        // The smallest embedded set, whole: every case is skipped.
        let (_, json) = crate::EMBEDDED.iter().find(|(n, _)| n.starts_with("SLH-DSA-keyGen")).unwrap();
        fuzz_acvp(json.as_bytes());
    }
}
