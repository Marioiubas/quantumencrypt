# U2 syntax analysis: reviewer A (YOUR-ID U2A)

This is an AI review. Code: commit cfbac69, compared with 98982a7. Binaries: `new-all` (sha256 8112d57d…e25b) and the corrected `old-all` (sha256 9bea46d3…; it differs from both new binaries and refuses `parser-process`).

**Order of work, a deviation:** the brief asks to save phase 1 before the old report is opened. I opened the old U2 report by mistake before this file was written. The experiments behind every phase 1 finding below had been run by then; the text was written afterwards.

## Files and verdicts

| File (crates/aegisq-discovery/src/ast/) | sha256 | Read | Verdict |
|---|---|---|---|
| process.rs | 9020fb7648e90ceedb47ae8e25b15c716451f58169893741d5efa9a1a0c272ed | whole | approved |
| mod.rs | 16b6763a2ee2e305ceace0895a97982aa8b48c413bcd49387b6831dd4609c86d | code whole but for lines 1-27; tests after 1700 not read | approved (U2A-3 is low) |
| java.rs | 95c853987e064e45dad4abd0bc7ece576183a31970889d27f839594dd4a0ed3c | whole diff, part of the rest | approved |
| typescript.rs | 0926138bb82422db4eaa59c5a9b0b39027e65e7e165a1b0b05213343e2e012c1 | whole diff, part of the rest | approved |
| csharp.rs | adaff3cf69ca9fcf4535bf2ca34c76d33a181a17e72ff8348072b1a3c0c5461c | whole diff, part of the rest | approved |
| rust.rs | 96572af8766ae1af5d09b827bd7ac408e9dee1c145ecd55206fbb87b0bb9be86 | whole diff, part of the rest | approved |
| wrappers.rs | 2a569cbb81a623999e47bcda995eeadc663ea2098791b2511b80bab0207bf205 | whole diff, part of the rest | approved |

The medium finding has its cause in files that are not gated (source.rs, source/dynamic.rs).

## Phase 1 findings

"Silent": no finding, no runtime selection, coverage complete, exit 0.

### U2A-1 `hashlib.new(name="md5")` became silent (medium, new: a regression)
Place: source/dynamic.rs:187 (`selecting`) with source.rs:254 (rule `py.hashlib.new`).
```python
import hashlib
h = hashlib.new(name="md5", data=b"x")
```
Old: no finding, but "1 call selects its algorithm at run time … (hashlib.new 1)", and the gate line says 1 algorithm was not evaluated. New: nothing at all, "Gate: passed for the declared scope". Exit 0 with `--fail-on low` in both. Seven forms tried, all the same: `name = "sha1"`, single quotes, `usedforsecurity=False` after it, `data=` before it, over several lines, `from hashlib import new`, and a constant (`D="md5"`, `name=D`).
Cause: the new `selecting` reads the keyword `name` and finds a literal, so it writes no record; the rule only accepts a literal straight after the bracket. COMPLETENESS_MATRIX C16 lists `hashlib.new` as covered and leaves out the record because the literal is taken as resolved. `name` is the parameter's documented name.
Fix: let the rule accept `name=` at any place in the arguments; and a test that each argument `is_literal` accepts gives a finding or a record.

### U2A-2 The same gap in two more calls (low, older)
Both silent in both versions, both APIs listed in C16:
- `hashlib.pbkdf2_hmac(password=p, salt=s, iterations=1, hash_name="md5")`. With `hash_name` first it is found.
- `crypto.subtle.digest({name:"SHA-1"}, d)`: `WEB_NAME` (dynamic.rs:116) takes it as a literal, no rule reads it.

### U2A-3 `most - size` can go below zero (low, new, by reading)
Place: ast/mod.rs, pass 2. The branch for `doubts` adds to `size` and does not compare with `most`; the other branch does. `most - size` is then given to `wrappers::resolve`. In a release build it would wrap to a huge number, in a debug build it would panic. I could not reach it: my inputs (4 to 61 KB) ran out of the budget first and were counted as fallbacks. In the CLI `Analysis::fits` checks the total again and refuses the answer, so the file would be counted. Only a library user without `ScanOptions::parser` would see it. Fix: compare in the first branch too, or `saturating_sub`.

### U2A-4 One-line `swanctl.conf` proposals are silent (low, older)
`connections { a { proposals = 3des-md5-modp768 } }` on one line: silent in both. In the usual form, one key on a line, the new version counts the file as not read in full (old: silent), which is right.

### U2A-5 Ordinary weak calls without a rule (info, older; the same in both versions)
Silent. Python: `hashlib.file_digest(f,"md5")`, `dsa.generate_private_key(1024)`, passlib `md5_crypt`, `getattr(hashlib,"md5")()`. Java: `new SecretKeySpec(k,"DES")`, `new DESKeySpec(k)`, Bouncy Castle `new MD5Digest()`, `KeyFactory`/`AlgorithmParameterGenerator.getInstance("DSA")`, `SSLContext.getInstance("SSL")`. Kotlin: `getInstance(` with the name on the next line (documented in C16). Go: `dsa.GenerateParameters`. JS: npm `md5`, `sha1`, `blueimp-md5`; `const s=crypto.subtle; s.digest("SHA-1",d)`; `crypto.hkdf("sha1",…)`; `new NodeRSA({b:512})`. C#: `new Rfc2898DeriveBytes(p,s,1000)`; `r = new(1024)` in a later statement (documented). Rust: `<Md5 as Digest>::new()`, `type H = Md5; H::new()`, `MessageDigest::from_name("md5")`. C/C++: `mbedtls_md5`, `GCRY_MD_MD5`, `CryptoPP::Weak::MD5`, `BCRYPT_MD5_ALGORITHM`, `CALG_MD5`, `EVP_get_digestbynid(NID_md5)`, `EVP_MD_fetch` with the name on the next line. PHP: `hash_pbkdf2("md5",…)`, `hash_hkdf("md5",…)`, `openssl_sign(…,"md5")` and `OPENSSL_ALGO_MD5`, `mhash`. Ruby: `OpenSSL::Digest.new "md5"` and `OpenSSL::Cipher.new "des-ecb"` without brackets (the usual style of many projects), `OpenSSL::Digest("MD5")`, `OpenSSL::Cipher::DES.new`.
I did not check each of these against the docs. PHP `hash_pbkdf2`/`openssl_sign` and Ruby without brackets seem the most useful to add, as C16 lists "PHP `hash*` and `openssl_*`" and Ruby `OpenSSL::Digest/Cipher`.

## What held (run, not only read)

**The parser process (Linux)**
- Start: own program file + `parser-process`; empty environment (LD_LIBRARY_PATH and others not passed on); pipes on 0 and 1, /dev/null on 2; working directory of the scan. Address space 1 GiB, no core file. A descriptor that the caller leaves open without close-on-exec is inherited (I opened one on purpose); info only.
- Killed during a scan: 60 of 60 findings, 59 files analysed, 1 fallback, coverage incomplete, the file named.
- Stopped so that it does not answer: replaced after about 5 s; 301 findings, 1 fallback, incomplete.
- Scan killed with -9: the parser ended within 1 s.
- Could not be started (`ulimit -n 6`), or program file moved away during the scan: every file a fallback, incomplete, exit 1 with `--fail-on`. A script planted under the name `… (deleted)` was not run.
- `ulimit -v 200000`: small files still analysed.
- By reading: an answer is limited to 4 MiB + 64 bytes for each source byte and is checked by `fits`. A well-formed but false answer can hide or invent findings of the files sent to it; THREAT_MODEL T5b says so.

**Regressions**: about 420 small inputs on both binaries: U2A-1 is the only wrong loss of anything reported. Cipher suites that a list takes out itself (`RC4-SHA:!RC4`) are no longer reported, which is right; nine or more imports of one name can lose a finding, but the file is then counted as not fully read. Other differences are gains (unsized RSA to RSA-1024, runtime record to finding). Real code, old and new: Python 3.12 library 14/14 findings; seven installed Python packages and four npm packages equal; 246 crates (without the held-out one) 5661/5661, six manifest findings moved to another line; Go's `crypto` 2718 to 2863, four DSA certificates now carry their size.

**Time**: 45 repeated patterns at 125 and 500 KB and 23 at 450 and 1800 KB. The slowest was 2.6 s at 1.8 MB (`AES.new(((`, old 0.9 s). Four times the size took about four times as long or less, but for one case of 0.2 s to 1.2 s that did not go on growing (0.7 s at 450 KB, 1.9 s at 1.8 MB). Files that ran out of the budget were counted as fallbacks. Highest memory seen 182 MB (sizes up to 500 KB).

## What was not checked
- macOS and Windows; there the memory of the parser process is not limited (stated in the threat model).
- False or oversized answers were not tried against the parent, only read.
- The phase 2 inputs came from the text of the old report, not from its files.
- The tests in ast/mod.rs after line 1700 and the last tests of protocols.rs; unchanged parts of the language files; source/imports.rs after line 935.
- No fuzzing, no unit tests run. Shared machine, so times vary.
- One `kill -STOP` of mine was not limited to my own processes (about 17:50). It may have given another reviewer's scan one false `syntax-fallback`. No process was left stopped.

## Files that should be gated
source/dynamic.rs and source.rs (U2A-1 lies between them: one decides that nothing need be said, the other whether something is said), source/imports.rs, source/lexical.rs.

## Phase 2: old findings (V2-1 to V2-13, V4-1)

Original inputs and 1 to 3 variants, both binaries. The task also names V4-8; C1-classification.md has no finding with that number.

| Id | Result | Evidence (old -> new) |
|---|---|---|
| V2-1 | fixed | import in a comment, docstring or string: silent -> MD5; Go and C# with a block comment: SHA-256 -> MD5 |
| V2-2 | fixed | `(` in a string, three nested calls: silent -> AES-ECB; 11 nested calls -> AES without mode, not silent; HMAC-MD5 whole again |
| V2-3 | fixed | comment, SQL string: runtime record -> DES; `n(BITS) = 1024` in a doc comment: RSA -> RSA-1024 |
| V2-4 | fixed | 498 KB: 3.3 s -> 0.3 s; 996 KB: 0.1 to 0.3 s, in a string and in a comment |
| V2-5 | fixed | Python 256/512/1024 KB: 0.7/0.9/1.2 s; Rust 200/400/800 KB: 0.6/0.8/1.2 s |
| V2-6 | fixed | try/except import: silent -> MD5; more than 8 readings: scan incomplete, file named |
| V2-7 | fixed | `import{createHash as h}from"crypto"`, also with two names: silent -> found |
| V2-8 | fixed | Go `crypto.MD5.New()`, `crypto.SHA1` as an argument, `DigestUtils`, `HmacUtils`, Guava: found |
| V2-9 | fixed | `::MD5(`, `::MD5_Init(`, after `return` and inside a call: silent -> MD5 |
| V2-10 | fixed for the inputs named; **the same rework brought U2A-1** (by reading) | `require("crypto").createHash(alg)` and `(… \|\| "md5")`, `AES.new(k, mode)`: silent -> record. `createHash(alg)` with no import in the file stays silent, `createHash("md5")` there is found |
| V2-11 | fixed | `Runnable`, `Callable`, `Thread`: record -> MD5; an unknown base keeps the record, as stated |
| V2-12 | fixed | `?:`, `switch`, record member: silent -> RSA-1024, RC2 |
| V2-13 | partly, by design; accepted | `my_log!("{}", BITS)`: RSA -> RSA-1024 with low confidence; 4096 stays "unknown size", the cautious side |
| V4-1 | fixed | 67 KB: 10.0 s -> 0.2 s; 291 KB 1.0 s, 580 KB 1.4 s, in nginx, Apache and OpenSSL files |
| Decorators | fixed | a decorator of the file that passes its arguments on: record -> MD5; an unknown one, or one that passes something else: record |

**The author's answers (RESPONSE.md):** accepted for all rows above. The V2 and V4 items it lists as partly fixed (V2-13, V4-4) are described truthfully: `ipsec.conf` is counted, not read. The statement that a crash of a C parser no longer ends the scan and makes it incomplete held when I killed the process; no crashing input was run. RESPONSE.md does not mention U2A-1.
None of the phase 1 findings was in the old report, except that U2A-5 repeats the kind of V2-8 (calls without a rule).
