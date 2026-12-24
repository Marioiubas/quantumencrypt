//! Out-of-process providers: the AegisQ provider protocol.
//!
//! A provider can be any program that answers one JSON request per line on
//! its stdin with one JSON response per line on its stdout. AegisQ never
//! links to it, so providers written in Go or C run without Rust FFI. The
//! protocol is described in `docs/PROVIDER_PROTOCOL.md`.
//!
//! The helper is untrusted input. Each response line is limited to
//! [`MAX_RESPONSE_LINE`] bytes and must arrive within a per-request timeout;
//! the envelope is parsed strictly (unknown fields are errors) and each
//! operation's outputs must be exactly the ones it defines. A crash, a
//! timeout, an oversized or malformed line, or a response to the wrong
//! request stops the provider, and that case and every later one is
//! reported as a failure, never as a pass or a skip. Text from the helper
//! (its name, skip reasons, error messages) reaches reports only with
//! control, bidirectional and invisible characters replaced and a length cap.

use crate::hex;
use crate::provider::{
    Answer, DsaInterface, DsaParam, KemParam, Provider, SignInput, SlhInterface, SlhParam, SlhSignInput, SlhVerifyInput, VerifyInput,
};
use aegisq_core::one_reading;
use aegisq_core::untrusted::is_unsafe_char;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, VecDeque};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The protocol version AegisQ speaks; sent in every request.
pub const PROTOCOL_VERSION: u32 = 1;
/// The longest response line accepted, in bytes, excluding the newline.
pub const MAX_RESPONSE_LINE: usize = 1 << 20;
/// How long AegisQ waits for each response by default.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
/// Cap on helper-supplied text (about line, skip reasons, errors), in characters.
pub(crate) const MAX_TEXT: usize = 240;
/// Cap on the helper's name, which must be `[A-Za-z0-9._-]`.
pub(crate) const MAX_NAME: usize = 40;
/// How much of the helper's stderr is kept for diagnostics, in bytes.
const STDERR_TAIL: usize = 2048;

/// One request/response exchange with a provider. The production transport
/// is a child process ([`External::spawn`]); tests can supply their own.
pub trait Transport: Send {
    /// Send one request line (no newline) and return one response line (no
    /// newline), or say why no response came.
    fn exchange(&mut self, request: &str) -> Result<String, String>;
}

/// A provider reached through the provider protocol.
pub struct External {
    name: String,
    about: String,
    session: Mutex<Session>,
}

struct Session {
    transport: Option<Box<dyn Transport>>,
    /// Why the provider stopped; once set, every request fails at once.
    stopped: Option<String>,
    next_id: u64,
}

impl External {
    /// Start `program` with `args` and complete the handshake.
    ///
    /// Fails only when the program cannot be started. A program that starts
    /// but does not complete the handshake gives a provider named after the
    /// program's file name, on which every case fails.
    pub fn spawn(program: &Path, args: &[String], timeout: Duration) -> io::Result<External> {
        let fallback = program.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let process = Process::start(program, args, timeout)?;
        Ok(External::with_transport(&fallback, Box::new(process)))
    }

    /// A provider over any transport. `fallback_name` names it in reports if
    /// the handshake fails.
    pub fn with_transport(fallback_name: &str, transport: Box<dyn Transport>) -> External {
        let mut ext = External {
            name: format!("external:{}", sanitise_name(fallback_name)),
            about: "out-of-process provider".into(),
            session: Mutex::new(Session { transport: Some(transport), stopped: None, next_id: 0 }),
        };
        match ext.call("hello", None, &[], |o| Ok((o.text("name")?, o.text("about")?))) {
            Answer::Value((name, about)) => match check_name(&name) {
                Ok(()) => {
                    ext.name = format!("external:{name}");
                    ext.about = format!("{about} (out-of-process)");
                }
                Err(e) => ext.stop(format!("the provider did not complete the handshake: {e}")),
            },
            Answer::Unsupported(why) => ext.stop(format!("the provider did not complete the handshake: hello unsupported: {why}")),
            Answer::Rejected(e) | Answer::Failed(e) => ext.stop(format!("the provider did not complete the handshake: {e}")),
        }
        ext
    }

    /// Why the provider stopped answering, or `None` while it still runs.
    pub fn stopped(&self) -> Option<String> {
        self.lock().stopped.clone()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Session> {
        // A panic while holding the lock cannot leave the session half
        // updated in a way that turns a failure into a pass.
        self.session.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn stop(&self, why: String) {
        let mut s = self.lock();
        s.transport = None; // drops (and so stops) the child
        s.stopped = Some(why);
    }

    /// Send one request and parse its outputs with `parse`, which must take
    /// every output it expects; any output left over is an error.
    fn call<T>(
        &self,
        op: &str,
        param: Option<&str>,
        inputs: &[(&str, String)],
        parse: impl FnOnce(&mut Outputs) -> Result<T, String>,
    ) -> Answer<T> {
        let mut s = self.lock();
        if let Some(why) = &s.stopped {
            return Answer::Failed(format!("the provider stopped earlier: {why}"));
        }
        let id = s.next_id;
        s.next_id += 1;
        let request = Request { protocol: PROTOCOL_VERSION, id, op, param, inputs: inputs.iter().map(|(k, v)| (*k, v.as_str())).collect() };
        let line = serde_json::to_string(&request).expect("requests serialise");
        let reply = match s.transport.as_mut() {
            Some(t) => t.exchange(&line).and_then(|r| parse_reply(&r, id)),
            None => Err("the provider is not running".into()),
        };
        let reply = match reply {
            Ok(r) => r,
            Err(e) => {
                let e = clean(&e, MAX_TEXT * 2);
                s.transport = None;
                s.stopped = Some(e.clone());
                return Answer::Failed(e);
            }
        };
        drop(s);
        match reply {
            Reply::Unsupported(why) => Answer::Unsupported(why.into()),
            Reply::Error(e) => Answer::Rejected(e),
            Reply::Ok(outputs) => {
                let mut o = Outputs(outputs);
                match parse(&mut o).and_then(|v| o.finish().map(|()| v)) {
                    Ok(v) => Answer::Value(v),
                    // The envelope was well formed and for this request, so
                    // the stream is still in step: only this case fails.
                    Err(e) => Answer::Failed(format!("malformed response to {op}: {}", clean(&e, MAX_TEXT))),
                }
            }
        }
    }
}

#[derive(Serialize)]
struct Request<'a> {
    protocol: u32,
    id: u64,
    op: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    param: Option<&'a str>,
    inputs: BTreeMap<&'a str, &'a str>,
}

/// The response envelope, before its shape is checked.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    id: u64,
    ok: Option<bool>,
    outputs: Option<BTreeMap<String, Value>>,
    unsupported: Option<bool>,
    reason: Option<String>,
    error: Option<String>,
}

pub(crate) enum Reply {
    Ok(BTreeMap<String, Value>),
    Unsupported(String),
    Error(String),
}

/// Parse one response line for request `id`.
pub(crate) fn parse_reply(line: &str, id: u64) -> Result<Reply, String> {
    // The derived reader would also take the fields as a list, and the last
    // of two outputs with one name.
    if !one_reading::is_object(line.as_bytes()) {
        return Err("malformed response: it is not a JSON object".into());
    }
    one_reading::check(line.as_bytes()).map_err(|why| format!("malformed response: {why}"))?;
    let e: Envelope = serde_json::from_str(line).map_err(|e| format!("malformed response: {}", one_reading::json_error(&e)))?;
    if e.id != id {
        return Err(format!("malformed response: answered request {} while {id} was waiting", e.id));
    }
    match e {
        Envelope { ok: Some(true), outputs: Some(o), unsupported: None, reason: None, error: None, .. } => Ok(Reply::Ok(o)),
        Envelope { ok: None, outputs: None, unsupported: Some(true), reason: Some(r), error: None, .. } => {
            if r.trim().is_empty() {
                return Err("malformed response: an unsupported answer needs a reason".into());
            }
            Ok(Reply::Unsupported(clean(&r, MAX_TEXT)))
        }
        Envelope { ok: None, outputs: None, unsupported: None, reason: None, error: Some(msg), .. } => {
            Ok(Reply::Error(clean(if msg.trim().is_empty() { "(no message)" } else { &msg }, MAX_TEXT)))
        }
        _ => Err("malformed response: it must be exactly one of {ok: true, outputs}, {unsupported: true, reason} or {error}".into()),
    }
}

/// An operation's outputs; each accessor takes the field it reads.
struct Outputs(BTreeMap<String, Value>);

impl Outputs {
    fn take(&mut self, key: &str) -> Result<Value, String> {
        self.0.remove(key).ok_or_else(|| format!("missing output '{key}'"))
    }

    fn hex(&mut self, key: &str) -> Result<Vec<u8>, String> {
        match self.take(key)? {
            Value::String(s) => hex::decode(&s).map_err(|e| format!("output '{key}': {e}")),
            _ => Err(format!("output '{key}' is not a hex string")),
        }
    }

    fn flag(&mut self, key: &str) -> Result<bool, String> {
        match self.take(key)? {
            Value::Bool(b) => Ok(b),
            _ => Err(format!("output '{key}' is not true or false")),
        }
    }

    fn text(&mut self, key: &str) -> Result<String, String> {
        match self.take(key)? {
            Value::String(s) if !s.trim().is_empty() => Ok(clean(&s, MAX_TEXT)),
            _ => Err(format!("output '{key}' is not a non-empty string")),
        }
    }

    fn finish(self) -> Result<(), String> {
        match self.0.keys().next() {
            None => Ok(()),
            Some(k) => Err(format!("unexpected output '{}'", clean(k, MAX_NAME))),
        }
    }
}

/// Replace control, bidirectional and invisible characters (terminal
/// escapes, newlines) with '?' and cap the length, so helper text cannot
/// forge report lines, rewrite a terminal or be shown in another order.
fn clean(s: &str, max: usize) -> String {
    let mut out: String = s.chars().take(max).map(|c| if is_unsafe_char(c) { '?' } else { c }).collect();
    if s.chars().nth(max).is_some() {
        out.push('…');
    }
    out
}

fn check_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty() && name.len() <= MAX_NAME && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    if ok {
        Ok(())
    } else {
        Err(format!("name '{}' must be 1 to {MAX_NAME} characters from A-Z, a-z, 0-9, '.', '_' and '-'", clean(name, MAX_NAME)))
    }
}

/// The program's file name made fit for a provider name.
fn sanitise_name(s: &str) -> String {
    let n: String = s.chars().take(MAX_NAME).map(|c| if c.is_ascii_alphanumeric() || "._-".contains(c) { c } else { '_' }).collect();
    if n.is_empty() {
        "unnamed".into()
    } else {
        n
    }
}

fn kem_name(p: KemParam) -> &'static str {
    match p {
        KemParam::MlKem512 => "ML-KEM-512",
        KemParam::MlKem768 => "ML-KEM-768",
        KemParam::MlKem1024 => "ML-KEM-1024",
    }
}

fn dsa_name(p: DsaParam) -> &'static str {
    match p {
        DsaParam::MlDsa44 => "ML-DSA-44",
        DsaParam::MlDsa65 => "ML-DSA-65",
        DsaParam::MlDsa87 => "ML-DSA-87",
    }
}

fn dsa_interface(i: DsaInterface) -> &'static str {
    match i {
        DsaInterface::External => "external",
        DsaInterface::Internal => "internal",
        DsaInterface::ExternalMu => "external_mu",
    }
}

fn slh_interface(i: SlhInterface) -> &'static str {
    match i {
        SlhInterface::External => "external",
        SlhInterface::Internal => "internal",
    }
}

fn h(b: &[u8]) -> String {
    hex::encode(b)
}

/// The inputs shared by ML-DSA and SLH-DSA signing and verification.
fn message_inputs(
    key: (&'static str, &[u8]),
    interface: &'static str,
    message: &[u8],
    context: &[u8],
    pre_hash: Option<&str>,
) -> Vec<(&'static str, String)> {
    let mut v = vec![(key.0, h(key.1)), ("interface", interface.to_string()), ("message", h(message)), ("context", h(context))];
    if let Some(ph) = pre_hash {
        v.push(("pre_hash", ph.to_string()));
    }
    v
}

impl Provider for External {
    fn name(&self) -> &str {
        &self.name
    }

    fn about(&self) -> &str {
        &self.about
    }

    fn ml_kem_keygen(&self, p: KemParam, d: &[u8], z: &[u8]) -> Answer<(Vec<u8>, Vec<u8>)> {
        self.call("ml_kem_keygen", Some(kem_name(p)), &[("d", h(d)), ("z", h(z))], |o| Ok((o.hex("ek")?, o.hex("dk")?)))
    }

    fn ml_kem_keygen_ek(&self, p: KemParam, d: &[u8], z: &[u8]) -> Answer<Vec<u8>> {
        self.call("ml_kem_keygen_ek", Some(kem_name(p)), &[("d", h(d)), ("z", h(z))], |o| o.hex("ek"))
    }

    fn ml_kem_encaps(&self, p: KemParam, ek: &[u8], m: &[u8]) -> Answer<(Vec<u8>, Vec<u8>)> {
        self.call("ml_kem_encaps", Some(kem_name(p)), &[("ek", h(ek)), ("m", h(m))], |o| Ok((o.hex("c")?, o.hex("k")?)))
    }

    fn ml_kem_decaps(&self, p: KemParam, dk: &[u8], c: &[u8]) -> Answer<Vec<u8>> {
        self.call("ml_kem_decaps", Some(kem_name(p)), &[("dk", h(dk)), ("c", h(c))], |o| o.hex("k"))
    }

    fn ml_kem_accepts_ek(&self, p: KemParam, ek: &[u8]) -> Answer<bool> {
        self.call("ml_kem_check_ek", Some(kem_name(p)), &[("ek", h(ek))], |o| o.flag("accepted"))
    }

    fn ml_kem_accepts_dk(&self, p: KemParam, dk: &[u8]) -> Answer<bool> {
        self.call("ml_kem_check_dk", Some(kem_name(p)), &[("dk", h(dk))], |o| o.flag("accepted"))
    }

    fn ml_dsa_keygen(&self, p: DsaParam, seed: &[u8]) -> Answer<(Vec<u8>, Vec<u8>)> {
        self.call("ml_dsa_keygen", Some(dsa_name(p)), &[("seed", h(seed))], |o| Ok((o.hex("pk")?, o.hex("sk")?)))
    }

    fn ml_dsa_sign(&self, p: DsaParam, i: &SignInput<'_>) -> Answer<Vec<u8>> {
        let mut inputs = message_inputs(("sk", i.sk), dsa_interface(i.interface), i.message, i.context, i.pre_hash);
        if let Some(rnd) = i.rnd {
            inputs.push(("rnd", h(rnd)));
        }
        self.call("ml_dsa_sign", Some(dsa_name(p)), &inputs, |o| o.hex("signature"))
    }

    fn ml_dsa_verify(&self, p: DsaParam, i: &VerifyInput<'_>) -> Answer<bool> {
        let mut inputs = message_inputs(("pk", i.pk), dsa_interface(i.interface), i.message, i.context, i.pre_hash);
        inputs.push(("signature", h(i.signature)));
        self.call("ml_dsa_verify", Some(dsa_name(p)), &inputs, |o| o.flag("valid"))
    }

    fn slh_dsa_keygen(&self, p: SlhParam, sk_seed: &[u8], sk_prf: &[u8], pk_seed: &[u8]) -> Answer<(Vec<u8>, Vec<u8>)> {
        let inputs = [("sk_seed", h(sk_seed)), ("sk_prf", h(sk_prf)), ("pk_seed", h(pk_seed))];
        self.call("slh_dsa_keygen", Some(p.name()), &inputs, |o| Ok((o.hex("pk")?, o.hex("sk")?)))
    }

    fn slh_dsa_sign(&self, p: SlhParam, i: &SlhSignInput<'_>) -> Answer<Vec<u8>> {
        let mut inputs = message_inputs(("sk", i.sk), slh_interface(i.interface), i.message, i.context, i.pre_hash);
        if let Some(addrnd) = i.addrnd {
            inputs.push(("addrnd", h(addrnd)));
        }
        self.call("slh_dsa_sign", Some(p.name()), &inputs, |o| o.hex("signature"))
    }

    fn slh_dsa_verify(&self, p: SlhParam, i: &SlhVerifyInput<'_>) -> Answer<bool> {
        let mut inputs = message_inputs(("pk", i.pk), slh_interface(i.interface), i.message, i.context, i.pre_hash);
        inputs.push(("signature", h(i.signature)));
        self.call("slh_dsa_verify", Some(p.name()), &inputs, |o| o.flag("valid"))
    }
}

// ---------------------------------------------------------------------------
// The child-process transport.
// ---------------------------------------------------------------------------

/// A running helper. Requests are written and responses read on their own
/// threads, so a helper that stops reading or writing cannot block AegisQ
/// past the timeout; when the transport is dropped the helper is killed.
struct Process {
    child: Child,
    requests: Option<Sender<Vec<u8>>>,
    responses: Receiver<Result<Vec<u8>, String>>,
    stderr: Arc<Mutex<VecDeque<u8>>>,
    timeout: Duration,
}

impl Process {
    fn start(program: &Path, args: &[String], timeout: Duration) -> io::Result<Process> {
        let mut child = Command::new(program).args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
        let (stdin, stdout, stderr) = (child.stdin.take(), child.stdout.take(), child.stderr.take());
        let (Some(mut stdin), Some(stdout), Some(mut stderr)) = (stdin, stdout, stderr) else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::other("the provider's standard streams are not available"));
        };
        let (req_tx, req_rx) = mpsc::channel::<Vec<u8>>();
        // Bounded: a provider that writes without being asked fills its pipe
        // and stalls, instead of growing this process's memory (AQ-05).
        let (resp_tx, resp_rx) = mpsc::sync_channel(1);
        let tail = Arc::new(Mutex::new(VecDeque::with_capacity(STDERR_TAIL)));
        let tail_w = Arc::clone(&tail);
        let spawned = std::thread::Builder::new()
            .name("provider-stdin".into())
            .spawn(move || {
                for line in req_rx {
                    if stdin.write_all(&line).and_then(|()| stdin.flush()).is_err() {
                        break;
                    }
                }
            })
            .and_then(|_| {
                std::thread::Builder::new().name("provider-stdout".into()).spawn(move || {
                    let mut r = BufReader::new(stdout);
                    loop {
                        let item = match read_line(&mut r, MAX_RESPONSE_LINE) {
                            Ok(Some(line)) => Ok(line),
                            Ok(None) => Err("the provider closed its output".to_string()),
                            Err(e) => Err(e),
                        };
                        let last = item.is_err();
                        if resp_tx.send(item).is_err() || last {
                            break;
                        }
                    }
                })
            })
            .and_then(|_| {
                std::thread::Builder::new().name("provider-stderr".into()).spawn(move || {
                    let mut buf = [0u8; 4096];
                    while let Ok(n @ 1..) = stderr.read(&mut buf) {
                        let mut t = tail_w.lock().unwrap_or_else(|e| e.into_inner());
                        t.extend(&buf[..n]);
                        let excess = t.len().saturating_sub(STDERR_TAIL);
                        t.drain(..excess);
                    }
                })
            });
        if let Err(e) = spawned {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
        Ok(Process { child, requests: Some(req_tx), responses: resp_rx, stderr: tail, timeout })
    }

    /// `what`, plus the helper's exit status and the end of its stderr when
    /// it has exited.
    fn gone(&mut self, what: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(1);
        let status = loop {
            match self.child.try_wait() {
                Ok(Some(s)) => break Some(s),
                Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
                _ => break None,
            }
        };
        let mut msg = what.to_string();
        if let Some(s) = status {
            msg.push_str(&format!(" ({s})"));
        }
        // Give the stderr reader a moment to collect the last words.
        std::thread::sleep(Duration::from_millis(20));
        let tail = self.stderr.lock().unwrap_or_else(|e| e.into_inner());
        let text = String::from_utf8_lossy(&tail.iter().copied().collect::<Vec<u8>>()).trim().to_string();
        if !text.is_empty() {
            let last: String = text.chars().rev().take(200).collect::<Vec<_>>().into_iter().rev().collect();
            msg.push_str(&format!("; its stderr ends: {}", clean(&last, 200)));
        }
        msg
    }
}

impl Transport for Process {
    fn exchange(&mut self, request: &str) -> Result<String, String> {
        let mut line = Vec::with_capacity(request.len() + 1);
        line.extend_from_slice(request.as_bytes());
        line.push(b'\n');
        if !self.requests.as_ref().is_some_and(|tx| tx.send(line).is_ok()) {
            return Err(self.gone("the provider stopped reading its input"));
        }
        match self.responses.recv_timeout(self.timeout) {
            Ok(Ok(line)) => String::from_utf8(line).map_err(|_| "malformed response: the line is not UTF-8".into()),
            Ok(Err(e)) => Err(self.gone(&e)),
            Err(RecvTimeoutError::Timeout) => Err(format!("no response within {} s", self.timeout.as_secs_f64())),
            Err(RecvTimeoutError::Disconnected) => Err(self.gone("the provider closed its output")),
        }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        // Closing stdin asks the helper to exit; it gets a moment before it
        // is killed.
        self.requests = None;
        let deadline = Instant::now() + Duration::from_millis(200);
        while Instant::now() < deadline {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Read one `\n`-terminated line of at most `max` bytes (a trailing `\r` is
/// dropped). `Ok(None)` at a clean end of input; an error for a longer line
/// or input that ends in the middle of a line.
pub(crate) fn read_line(r: &mut impl BufRead, max: usize) -> Result<Option<Vec<u8>>, String> {
    let mut line = Vec::new();
    loop {
        let buf = match r.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("reading the provider's output: {e}")),
        };
        if buf.is_empty() {
            return if line.is_empty() { Ok(None) } else { Err("malformed response: the output ended in the middle of a line".into()) };
        }
        let (chunk, done) = match buf.iter().position(|&b| b == b'\n') {
            Some(i) => (&buf[..i], i + 1),
            None => (buf, buf.len()),
        };
        if line.len() + chunk.len() > max {
            return Err(format!("a response line is longer than {} MiB", max >> 20));
        }
        line.extend_from_slice(chunk);
        let newline = done > chunk.len();
        r.consume(done);
        if newline {
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Ok(Some(line));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn lines(input: &[u8], max: usize) -> Vec<Result<Option<Vec<u8>>, String>> {
        let mut r = BufReader::with_capacity(3, Cursor::new(input.to_vec()));
        let mut out = Vec::new();
        loop {
            let x = read_line(&mut r, max);
            let end = !matches!(x, Ok(Some(_)));
            out.push(x);
            if end {
                return out;
            }
        }
    }

    #[test]
    fn reads_bounded_lines() {
        assert_eq!(lines(b"ab\ncd\r\n\n", 8), [Ok(Some(b"ab".to_vec())), Ok(Some(b"cd".to_vec())), Ok(Some(vec![])), Ok(None)]);
        // Exactly at the limit is fine; one byte more is not.
        assert_eq!(lines(b"abcd\n", 4)[0], Ok(Some(b"abcd".to_vec())));
        assert!(lines(b"abcde\n", 4)[0].as_ref().unwrap_err().contains("longer than"));
        assert!(lines(b"abcdefghij", 4)[0].is_err());
        // Input that ends mid-line is malformed, not a line.
        assert!(lines(b"ab\ncd", 8)[1].as_ref().unwrap_err().contains("middle of a line"));
    }

    #[test]
    fn envelopes_have_exactly_one_shape() {
        assert!(matches!(parse_reply(r#"{"id":3,"ok":true,"outputs":{}}"#, 3), Ok(Reply::Ok(_))));
        assert!(matches!(parse_reply(r#"{"id":3,"unsupported":true,"reason":"r"}"#, 3), Ok(Reply::Unsupported(_))));
        assert!(matches!(parse_reply(r#"{"id":3,"error":"e"}"#, 3), Ok(Reply::Error(_))));
        // A well-formed answer to a different request.
        assert!(parse_reply(r#"{"id":3,"ok":true,"outputs":{}}"#, 4).is_err());
        for bad in [
            r#"{"id":3}"#,
            r#"{"id":3,"ok":true}"#,
            r#"{"id":3,"outputs":{}}"#,
            r#"{"id":3,"ok":false,"outputs":{}}"#,
            r#"{"id":3,"ok":true,"outputs":{},"error":"x"}"#,
            r#"{"id":3,"unsupported":false,"reason":"r"}"#,
            r#"{"id":3,"unsupported":true}"#,
            r#"{"id":3,"unsupported":true,"reason":""}"#,
            r#"{"id":3,"ok":true,"outputs":{},"extra":1}"#,
            r#"{"id":-1,"error":"e"}"#,
            r#"{"id":3,"id":3,"error":"e"}"#,
            r#"[3]"#,
            "",
        ] {
            assert!(parse_reply(bad, 3).is_err(), "{bad}");
        }
    }

    #[test]
    fn cleans_text() {
        assert_eq!(clean("a\u{1b}[0m\nb", 100), "a?[0m?b");
        assert_eq!(clean("a\u{202e}b\u{200b}c\u{85}", 100), "a?b?c?");
        assert_eq!(clean("abcdef", 3), "abc…");
        assert_eq!(sanitise_name("my helper/v2"), "my_helper_v2");
        assert_eq!(sanitise_name(""), "unnamed");
        assert!(check_name("go-mlkem").is_ok());
        assert!(check_name("a b").is_err() && check_name("").is_err() && check_name(&"x".repeat(41)).is_err());
    }
}
