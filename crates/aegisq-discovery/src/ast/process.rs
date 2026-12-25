//! Syntax analysis in a process of its own.
//!
//! Tree-sitter's runtime and grammars are C. A crash in them, or memory use
//! without a bound, would end the scan or the machine it runs on. So `aegisq`
//! starts itself once more as a parser ([`serve`]) and sends it one source
//! file at a time. The process has a limit on its memory (Linux) and on the
//! time of an answer. When it dies or is too slow, that one file falls back to
//! line rules and counts as a coverage failure, as when the parse budget runs
//! out, and the next file gets a new process.
//!
//! This contains faults. It is no sandbox: the process has the rights of the
//! user who runs the scan.
//!
//! A request is the grammar's place in [`Grammar::ALL`] (one byte), the length
//! of the text (four bytes, little endian) and the text. The answer is a
//! length and the [`Analysis`] as JSON, `null` without one. The parent does
//! not trust an answer: its length is limited, and every offset and line in it
//! must lie in the text.

use super::{Analysis, Grammar, MAX_SOURCE};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::time::Duration;

/// The longest wait for an answer. The parse budget ends most files long
/// before; this ends what does not look at the clock.
const ANSWER_TIME: Duration = Duration::from_secs(5);
/// The most address space of the process (1 GiB).
#[cfg(target_os = "linux")]
const MEMORY: u64 = 1 << 30;
/// The longest answer: this many bytes, and [`ANSWER_PER_BYTE`] more for each
/// byte of the text.
const ANSWER_BASE: usize = 4 << 20;
const ANSWER_PER_BYTE: usize = 64;

/// A process that answers one request after another.
#[derive(Debug)]
struct Running {
    child: Child,
    requests: Sender<(Vec<u8>, usize)>,
    answers: Receiver<io::Result<Vec<u8>>>,
}

impl Running {
    fn start(program: &Path, args: &[String]) -> io::Result<Running> {
        let mut command = Command::new(program);
        command.args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
        // It needs nothing from there. Windows cannot start programs without.
        #[cfg(unix)]
        command.env_clear();
        let mut child = command.spawn()?;
        let (Some(mut to), Some(mut from)) = (child.stdin.take(), child.stdout.take()) else {
            return Err(io::Error::other("no pipes"));
        };
        let (requests, todo) = channel::<(Vec<u8>, usize)>();
        let (done, answers) = channel();
        // Reads and writes wait for the process, so they are not done on the
        // thread that watches the time. It ends when the process does.
        std::thread::Builder::new().spawn(move || {
            while let Ok((request, longest)) = todo.recv() {
                let answer = to.write_all(&request).and_then(|()| to.flush()).and_then(|()| read_block(&mut from, longest));
                let failed = answer.is_err();
                if done.send(answer).is_err() || failed {
                    return;
                }
            }
        })?;
        Ok(Running { child, requests, answers })
    }

    fn ask(&mut self, request: Vec<u8>, longest: usize, time: Duration) -> io::Result<Vec<u8>> {
        let gone = || io::Error::from(io::ErrorKind::BrokenPipe);
        self.requests.send((request, longest)).map_err(|_| gone())?;
        match self.answers.recv_timeout(time) {
            Ok(answer) => answer,
            Err(RecvTimeoutError::Timeout) => Err(io::ErrorKind::TimedOut.into()),
            Err(RecvTimeoutError::Disconnected) => Err(gone()),
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        // It keeps nothing, so it need not end by itself.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The parser process of one scan.
#[derive(Debug)]
pub struct Parser {
    program: PathBuf,
    args: Vec<String>,
    time: Duration,
    running: Option<Running>,
    /// What to take for the answer to every request, without a process.
    canned: Option<Vec<u8>>,
}

impl Clone for Parser {
    /// The same program, not yet running.
    fn clone(&self) -> Parser {
        Parser { running: None, program: self.program.clone(), args: self.args.clone(), time: self.time, canned: self.canned.clone() }
    }
}

impl Parser {
    /// A parser that `program` with `args` runs: a program that calls
    /// [`serve`]. It is started for the first file.
    pub fn new(program: PathBuf, args: Vec<String>) -> Parser {
        Parser { program, args, time: ANSWER_TIME, running: None, canned: None }
    }

    /// A parser that always gets `answer`, for the fuzz target `ast_answer`:
    /// what a process that a crafted file took over could send.
    pub(crate) fn that_answers(answer: Vec<u8>) -> Parser {
        Parser { canned: Some(answer), ..Parser::new(PathBuf::new(), Vec::new()) }
    }

    /// [`super::analyze`] in the process. `None` too when it cannot be
    /// started, ends, is too slow, or answers what cannot be.
    pub fn analyze(&mut self, g: Grammar, src: &str) -> Option<Analysis> {
        if src.len() > MAX_SOURCE {
            return None;
        }
        if let Some(answer) = &self.canned {
            return accept(answer, src)?;
        }
        let mut request = Vec::with_capacity(src.len() + 5);
        request.push(u8::try_from(Grammar::ALL.iter().position(|x| *x == g)?).ok()?);
        request.extend(u32::try_from(src.len()).ok()?.to_le_bytes());
        request.extend(src.as_bytes());
        let mut running = match self.running.take() {
            Some(r) => r,
            None => Running::start(&self.program, &self.args).ok()?,
        };
        let answer = running.ask(request, ANSWER_BASE + ANSWER_PER_BYTE * src.len(), self.time).ok()?;
        let analysis = accept(&answer, src)?;
        // Whatever failed above has ended the process: `running` is dropped.
        self.running = Some(running);
        analysis
    }
}

/// What `answer` says about `src`, or `None` when it cannot be an answer.
fn accept(answer: &[u8], src: &str) -> Option<Option<Analysis>> {
    let analysis: Option<Analysis> = serde_json::from_slice(answer).ok()?;
    if analysis.as_ref().is_some_and(|a| !a.fits(src)) {
        return None;
    }
    Some(analysis)
}

/// A block of at most `longest` bytes behind its length.
fn read_block(from: &mut impl Read, longest: usize) -> io::Result<Vec<u8>> {
    let mut len = [0; 4];
    from.read_exact(&mut len)?;
    let len = u32::from_le_bytes(len);
    if len as usize > longest {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // Grows with what arrives, not with what the length says.
    let mut out = Vec::new();
    from.take(len.into()).read_to_end(&mut out)?;
    if out.len() != len as usize {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(out)
}

/// Limit what this process can use. A parse that needs more memory ends it.
fn limit() -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use rustix::process::{getrlimit, set_parent_process_death_signal, setrlimit, Resource, Rlimit, Signal};
        // It ends with the scan, also in the middle of a file.
        set_parent_process_death_signal(Some(Signal::KILL))?;
        // A lower limit that the scan was started with stays.
        let given = getrlimit(Resource::As);
        let most = [given.current, given.maximum].into_iter().flatten().fold(MEMORY, u64::min);
        setrlimit(Resource::As, Rlimit { current: Some(most), maximum: Some(most) })?;
        // A dump would hold the source text.
        setrlimit(Resource::Core, Rlimit { current: Some(0), maximum: Some(0) })?;
    }
    Ok(())
}

/// Be the parser process: answer requests from `from` on `to` until `from`
/// ends.
pub fn serve(from: &mut impl Read, to: &mut impl Write) -> io::Result<()> {
    limit()?;
    answer_all(from, to)
}

fn answer_all(from: &mut impl Read, to: &mut impl Write) -> io::Result<()> {
    loop {
        let mut grammar = Vec::new();
        if from.by_ref().take(1).read_to_end(&mut grammar)? == 0 {
            return Ok(());
        }
        let text = read_block(from, MAX_SOURCE)?;
        let known = Grammar::ALL.get(usize::from(grammar[0])).zip(std::str::from_utf8(&text).ok());
        let Some((g, src)) = known else { return Err(io::ErrorKind::InvalidData.into()) };
        let analysis = std::panic::catch_unwind(|| super::analyze(*g, src)).unwrap_or(None);
        let answer = serde_json::to_vec(&analysis)?;
        to.write_all(&u32::try_from(answer.len()).map_err(io::Error::other)?.to_le_bytes())?;
        to.write_all(&answer)?;
        to.flush()?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PYTHON: &str = "KEY = 1024\ndef f(n):\n    KEY2 = 2048  # é\n    return rsa.generate_private_key(65537, key_size=n)\n\
                          class A(B):\n    N = 3\n    def g(self):\n        return f(KEY), hashlib.new(\"md5\"), f(self.N)\n";

    fn request(g: Grammar, src: &str) -> Vec<u8> {
        let mut out = vec![Grammar::ALL.iter().position(|x| *x == g).unwrap() as u8];
        out.extend((src.len() as u32).to_le_bytes());
        out.extend(src.as_bytes());
        out
    }

    /// An analysis comes back from the process as it was made, in every
    /// grammar, and passes the checks of the parent.
    #[test]
    fn an_answer_is_the_analysis_that_was_made() {
        let c = "const K = 2048; class A { static N = K; f(n) { /* é */ return rsa(n,\n { bits: N, name: 'x' }); } }\nfunction g(K) { return new A().f(K); }";
        let cases = [
            (Grammar::Python, PYTHON),
            (Grammar::JavaScript, c),
            (Grammar::TypeScript, c),
            (Grammar::Tsx, c),
            (Grammar::Java, "class A { static final int N = 1024; void f(int n) { k.initialize(n); } void g() { f(N); /* é */ c.getInstance(\"DES\"); } }"),
            (Grammar::CSharp, "class A { const int N = 1024; void F(int n) { RSA.Create(n); }\r void G() { F(N); D.Create(\"DES\"); } }"),
            (Grammar::Go, "package a\nconst N = 1024\nfunc f(n int) { rsa.GenerateKey(r, n) }\nfunc g() { f(N); md5.New() }\n"),
            (Grammar::Rust, "const N: usize = 1024;\nfn f(n: usize) { RsaPrivateKey::new(&mut rng, n); }\nfn g() { f(N) }\n"),
            (Grammar::Python, ""),
        ];
        let (mut requests, mut answers) = (Vec::new(), Vec::new());
        for (g, src) in cases {
            requests.extend(request(g, src));
        }
        answer_all(&mut &requests[..], &mut answers).unwrap();
        let mut answers = &answers[..];
        for (g, src) in cases {
            let answer = read_block(&mut answers, usize::MAX).unwrap();
            let analysis: Option<Analysis> = serde_json::from_slice(&answer).unwrap();
            let analysis = analysis.unwrap_or_else(|| panic!("{g:?}"));
            assert!(analysis.fits(src), "{g:?}");
            assert_eq!(analysis, super::super::analyze(g, src).unwrap(), "{g:?}");
            assert!(src.is_empty() || !analysis.calls.is_empty(), "{g:?}");
        }
        assert!(answers.is_empty());
    }

    #[test]
    fn a_request_that_cannot_be_ends_the_process() {
        for bad in [&b"\x08\0\0\0\0"[..], b"\0\x01\0\0\0\xff", b"\0\xff\xff\xff\xffa", b"\0\x05\0\0\0abc", b"\0"] {
            let mut out = Vec::new();
            assert!(answer_all(&mut &*bad, &mut out).is_err(), "{bad:?}");
            assert!(out.is_empty());
        }
    }

    /// Every number of an answer, one at a time, set to one that is too
    /// large: none that stands for a place in the text gets through.
    #[test]
    fn an_answer_about_places_outside_the_text_is_refused() {
        fn numbers(v: &mut serde_json::Value, f: &mut impl FnMut(&mut serde_json::Value)) {
            match v {
                serde_json::Value::Number(_) => f(v),
                serde_json::Value::Array(a) => a.iter_mut().for_each(|v| numbers(v, f)),
                serde_json::Value::Object(o) => o.values_mut().for_each(|v| numbers(v, f)),
                _ => {}
            }
        }
        let good = serde_json::to_value(super::super::analyze(Grammar::Python, PYTHON)).unwrap();
        let mut count = 0;
        numbers(&mut good.clone(), &mut |_| count += 1);
        assert!(count > 30, "{count}");
        let mut passed = Vec::new();
        for changed in 0..count {
            let (mut bad, mut i) = (good.clone(), 0);
            numbers(&mut bad, &mut |v| {
                if i == changed {
                    *v = 1_000_000.into();
                }
                i += 1;
            });
            let bad: Analysis = serde_json::from_value(bad).unwrap();
            if bad.fits(PYTHON) {
                passed.push(bad);
            }
        }
        // Only what `Scopes::bound` holds, which is compared and never used
        // as a place.
        for mut a in passed {
            let made = super::super::analyze(Grammar::Python, PYTHON).unwrap();
            assert_ne!(a, made);
            a.scopes.bound.clone_from(&made.scopes.bound);
            assert_eq!(a, made);
        }
    }

    /// A process that ends, answers nonsense, says it answers more than it
    /// may, or does not answer costs its file the analysis and nothing else.
    #[cfg(unix)]
    #[test]
    fn a_process_that_fails_costs_one_file_its_analysis() {
        let started = std::time::Instant::now();
        for script in [
            "exit 0",
            "kill -ABRT $$",
            "/bin/cat",
            "printf '\\004\\000\\000\\000null'",
            "printf '\\002\\000\\000\\000{}'; exec /bin/sleep 100",
            "printf '\\377\\377\\377\\377'; exec /bin/cat /dev/zero",
            "exec /bin/sleep 100",
        ] {
            let mut parser = Parser::new("/bin/sh".into(), vec!["-c".into(), script.into()]);
            parser.time = Duration::from_millis(500);
            for _ in 0..2 {
                assert!(parser.analyze(Grammar::Python, PYTHON).is_none(), "{script}");
            }
            assert!(parser.running.is_none() || script.contains("null"), "{script}");
        }
        assert!(Parser::new("/does/not/exist".into(), vec![]).analyze(Grammar::Python, PYTHON).is_none());
        assert!(started.elapsed() < Duration::from_secs(60), "{:?}", started.elapsed());
    }
}
