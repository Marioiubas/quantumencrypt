# PB: reviewer B, phase 1 (parser process; probe TLS)

This is an AI review. Commit cfbac69. Independent: no other report was opened.
Runs: `new-all` and `old-all` (98982a7), Linux, address space capped with `ulimit -v`, localhost servers only.

## Verdicts

| File | sha256 | Read | Verdict |
|---|---|---|---|
| crates/aegisq-discovery/src/ast/process.rs | 9020fb7648e90ceedb47ae8e25b15c716451f58169893741d5efa9a1a0c272ed | whole | approved |
| crates/aegisq-discovery/src/ast/mod.rs | 16b6763a2ee2e305ceace0895a97982aa8b48c413bcd49387b6831dd4609c86d | whole, except the tests | changes requested (stated rule not true: PB-2) |
| crates/aegisq-discovery/src/source.rs | 7dcf21be208b2142d0a98c518490a1e7aa0fb7ba65be910a1180dce6d660164d | only `scan_source_full`, `call_evidence`, `resolved_note`, `opens_literal` | changes requested (PB-1) |
| crates/aegisq-discovery/src/lib.rs | 325ad757a91d28cc963a0ba1afef799982a4e26ec35403354dfad4aae08cab50 | only scan, session, `analyze`, coverage counts | not reviewed (parts read hold) |
| crates/aegisq-cli/src/cmd/scan.rs | 4bdbe9c0d05b081978a1c370432717f51eed7f6231b5df0d60e1bb121f554faf | whole | approved (PB-4 low) |
| crates/aegisq-cli/src/main.rs | 387ed5d884fef6545a120b5d9e79e3f26742a988b558ecac6049fa04df1b0f9e | whole | approved |
| crates/aegisq-probe/src/tls.rs | 70bc7f966fe7e861ed00457028486e18d5e5e8a39f852eae3df26c37e6ac5a54 | whole, and diff | changes requested (PB-3) |
| crates/aegisq-probe/src/lib.rs | 27d1351ab33c32487eb68095e7cc565a40eedfc2bd03379a6a1d66e23a7cc1de | whole, and diff | approved |

Also read, no verdict: probe `legacy.rs` and `tls12.rs` (most of them), `cmd/probe.rs` coverage, `binary/mod.rs` Session, `oci.rs` start.

## Findings

### PB-1, high, crates/aegisq-discovery/src/source.rs:1174 (older than 98982a7, still there): a source file of 442 bytes ends the scan

Input `a.py` (442 bytes; the argument is repeated 26 times):

```
x123457x123457 = 123457
f(x123457x123457, x123457x123457, ... )
```

`aegisq scan DIR` with default options. Address space capped at 6 GB:

| arguments | bytes | old | new |
|---|---|---|---|
| 20 | 346 | 0.76 s, 273 MB | 0.76 s, 275 MB |
| 22 | 378 | 2.5 s, 1089 MB | 2.4 s, 1092 MB |
| 24 | 410 | 10.7 s, 4641 MB | 9.5 s, 4644 MB |
| 26 | 442 | abort (SIGABRT, status 134) | abort, "memory allocation of 3489660929 bytes failed" |

Memory **doubles for each further argument**. Without a cap it takes all memory of the machine. No report is written, and the
other files of the tree are lost. It is the main process that dies, not the parser process, so the new isolation does not help.
Same abort in new with `a.js` (674 bytes), `A.java` (710 bytes), and a `a.py` in a zip (772 bytes). `--no-syntax` avoids it (0.07 s).
No rule has to match: the evidence is built for every rendered call before matching.

Cause: `call_evidence` goes through `call.resolved`, one entry for **each use** of a constant, and each time replaces the value by the
constant's name in the text made so far. A name may contain its own value more than once (digits are allowed in names), so the text
doubles each round. It needs a value that is not shown (here a number of six digits; 12345 did not trigger it).
Fix: build the evidence in one pass from the places of the resolved values, never replacing in replaced text; replace each
(name, value) once; put a limit on the length; build it only when a rule matched.

### PB-2, low, crates/aegisq-discovery/src/ast/mod.rs `Analysis::fits` (new): the text in `resolved` is not bounded, so a small answer can end the parent

`fits` says there is "no more text than an analysis renders", and THREAT_MODEL T5b says the same. Only `CallText::text` is counted.
`resolved[].name` and `.value`, and the names and values of `constants`, `functions` and `shadows`, are free text of any length, and
`resolved` may have any number of entries.
Stand-in parser that answers one call `hashlib.md5(zq)` with 40 `resolved` entries `{"name":"zqzq","value":"zq","line":1}` (under 3 KB):
`fits` accepts it, and the parent aborts after 14 s ("memory allocation of 4294967322 bytes failed", status 134).
So a well-formed lie can do more than hide or make up findings: it can end the scan. Low, because it needs a parser process that was
taken over, and that has the user's rights anyway. The cause of the growth is PB-1. `ast_answer` should have a seed like this.
Fix: each `value` and name must be text of the file (the fuzz target already checks this for honest answers), and count them.
Beside it: the parent's memory for the largest answer. A 2 MiB file and an answer of 138 MB whose `scopes.around` is `0,0,0,...` takes 1200 MB
and 2.3 s before it is refused; 138 MB of empty calls takes 320 MB and 1.8 s and is accepted. Bounded, but above the 1 GiB the child may use.

### PB-3, medium (a judgement; low if a sentence in the scope is thought enough), crates/aegisq-probe/src/tls.rs `config`/`probe` (older): a server's second certificate is never seen, and the probe says complete

Server: `openssl s_server -cert E.pem -key E.key -dcert W.pem -dkey W.key -cipher DEFAULT@SECLEVEL=0`; E is ECDSA P-256, W is **RSA-1024 with SHA-1**.
Certificates of two kinds on one port are a common setup. `openssl s_client -tls1_2 -sigalgs RSA+SHA256:RSA+SHA1` gets the RSA-1024 one.
Old and new probe: only `probe.tls.certificate ECDSA-P256`, `"complete": true`, no warning, no note about RSA.
Every handshake offers the same signature algorithms, so the server always picks the same certificate.
A related case: a server that shows an RSA certificate in TLS 1.3 and an ECDSA one in TLS 1.2. The TLS 1.2 check reads the ServerHello only;
the report has a suite finding "ECDSA", no certificate, `complete: true`. The module header says so, the report does not.
The scope statement ("the certificates presented in the TLS 1.3 and 1.2 handshakes"; "Not tested: ...") does not name either gap.
Fix: at the least add both to "Not tested"; better one handshake more that offers only RSA, or only ECDSA, whichever was not seen.

### PB-4, low, crates/aegisq-cli/src/cmd/scan.rs `parser` (new): without /proc every scan ends with status 2

`current_exe` is asked before it is known whether any source will be parsed. In a mount namespace with no usable /proc:
`aegisq scan t1` and also `aegisq scan --kms-export x.json` (which parses no source): "cannot find the program that parses source code
(--no-syntax does without): no /proc/self/exe available". Old: `scan t1` works. It fails closed and names the way out.
Fix: ask when the first source file comes, and let a failure count as a syntax fallback.

### Info (no change needed for approval)

- PB-5, process.rs `limit`, by reading: `RLIMIT_CORE = 0` does not stop a dump when `core_pattern` is a pipe (core(5)), so "writes no core
  dump" depends on the handler. `PR_SET_DUMPABLE = 0` would hold.
- PB-6: the child inherits file descriptors that the caller of `aegisq` left open without close-on-exec (seen: fd 3, `/etc/passwd`, in `/proc/PID/fd`) and the
  working directory. Environment: 0 bytes, stderr is /dev/null.
- PB-7: a parser that never answers costs 5 s for **each** file (2 files: 10.2 s) with no limit in a row. Linear and documented; a
  thousand such files take 83 minutes. After some timeouts in a row the scan could stop asking.
- PB-8, by reading: the path of the program is fixed when the scan starts, and the exchange has no version. If `aegisq` is upgraded in place during a scan,
  a restart runs the other version. On Linux `/proc/self/exe` avoids it.
- PB-9, ast/mod.rs `engine::analyze` (new), by reading: text rendered for a name "in doubt" adds to `size` without the check
  `size > most`, and `most - size` is then computed; it can go below zero when only such texts were rendered. Seen: a Rust file of 10 kB
  (`m!(N);` and then `f(N,` nested 2000 times) is parsed by old and falls back in new, counted. `fits` would refuse too much text in any
  case, but a library that parses in its own process has no such check. Whether the limit, the subtraction or the time ended it was not
  established. Fix: check `size` there too.

## Checked, and it held

Parser process
- Exits at once, sleeps, is killed with SIGKILL (5 times), is stopped with SIGSTOP: the scan goes on, each lost file is in
  `syntax_fallbacks` and `coverage_failures` (6 disturbances: 13 fallbacks, against 7 without). `--fail-on critical` fails with "incomplete scan".
  Fallbacks of archive members are added (`add_member_failures`); kill and wait in `Drop`, so no zombies and no thread kept.
- Parent killed with SIGKILL: the child ends too.
- 120 files of 300 kB in one process: 113 parsed and 7 fallbacks, old 106 and 14, so memory does not add up against the 1 GiB limit.
  Eleven dense 2 MB files: the same fallbacks in old and new. Files near the 750 ms budget can go either way in both, as before.
- Started only from `current_exe` with a fixed argument; no shell, no name from the tree. `--image` and AI scans use the same session.
  `--kms-export` alone parses no source. Library default and fuzz targets parse in their own process, as documented.
- Offsets, lines, `around` (also cycles: at most 64 steps) are checked before use. No panic found by reading for an accepted answer.
- A made-up call text with an escape sequence, U+202E and a token-like string came out cleaned and `[REDACTED]`.
- An answer with nothing in it is accepted as "nothing found" (scan complete). That a taken-over process can hide findings, also of later files,
  is stated in T5b. So is that macOS and Windows have no memory limit.

Probe
- Hybrid-only server (OpenSSL 3.5, TLS 1.3): classical groups read as refused, complete, correct.
- Servers that alternate two chains: both reported, with a note (new; the old report kept one).
- handshake_failure after a HelloRetryRequest is "not determined", not "refused"; the gate says inconclusive.
- Endless ChangeCipherSpec records, and an endless 16 MB handshake message: under 0.2 s, 13 MB, inconclusive.
- RSA-1024, TLS 1.2 only, client certificate demanded: certificate reported although no handshake completes, inconclusive.
- By reading: only fixed ClientHellos, rustls handshakes and close_notify are sent; one deadline per handshake, four timeouts per target; alerts other
  than 40, 70 and 71 before a choice are "unknown"; 32 certificates per chain, the rest counted; texts go through `Said::clean`.
- H-3: `RecordOnly` and `config` are private, `handshake` returns a record and never the connection, only the CLI's `probe` feature depends on the crate.

## Not checked

Windows and macOS (by reading only); the grammars and `wrappers.rs`; the rest of `source.rs` and discovery `lib.rs`; bugs of the C parsers; time of
lies that aim at `experimental-helpers`; SOCKS and STARTTLS exchanges; a run on a full process table.

## Should be gated

`crates/aegisq-discovery/src/source.rs`: it handles every answer of the parser process and holds PB-1.
