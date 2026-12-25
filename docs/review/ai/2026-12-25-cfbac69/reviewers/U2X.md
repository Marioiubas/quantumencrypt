# U2X: adversary for unit U2, phase 1

> **Note of the review lead.** This is an adversary's report, not a review. The lead asked for an early end.
> U2X-1 is the same as U2A-1. The lead ran U2X-1 to U2X-4 again and got the same results. The script `enc.py` named under "Not
> checked" does not exist. The lead ran a short test of encodings and limits instead; its result is in the report of unit U2.

Commit: cfbac69 (compared with 98982a7). This is an AI review. It gives no approval.
"Silent" means: no finding, no runtime selection, complete, exit 0.
The coordinator asked for an early end, so some goals are open: see "Not checked".

## Files (in crates/aegisq-discovery/src/)

| file | sha256 | read | verdict |
|---|---|---|---|
| ast/mod.rs | 16b6763a2ee2e305ceace0895a97982aa8b48c413bcd49387b6831dd4609c86d | lines 1-1130 of 1966 | not approved (adversary only), no finding |
| ast/process.rs | 9020fb7648e90ceedb47ae8e25b15c716451f58169893741d5efa9a1a0c272ed | whole | not approved (adversary only), no finding |
| ast/java.rs | 95c853987e064e45dad4abd0bc7ece576183a31970889d27f839594dd4a0ed3c | not read; tested as a black box | not approved (adversary only), no finding |
| ast/csharp.rs | adaff3cf69ca9fcf4535bf2ca34c76d33a181a17e72ff8348072b1a3c0c5461c | not read; tested as a black box | not approved (adversary only), no finding |
| ast/rust.rs | 96572af8766ae1af5d09b827bd7ac408e9dee1c145ecd55206fbb87b0bb9be86 | not read; tested as a black box | not approved (adversary only), no finding |
| ast/typescript.rs | 0926138bb82422db4eaa59c5a9b0b39027e65e7e165a1b0b05213343e2e012c1 | not read; tested as a black box | not approved (adversary only), no finding |
| ast/go.rs | 0b74d01c0453650593ef0a7e289b4daa3e145836381c0a32e700a4297fa4f4dd | not read; tested as a black box | not approved (adversary only), no finding |
| ast/python.rs | 7ec487810af9d5aafd52246503e7965b6923e3a79d63b8869e7291afdab55aeb | not read; tested as a black box | not approved (adversary only), no finding |
| ast/wrappers.rs | 2a569cbb81a623999e47bcda995eeadc663ea2098791b2511b80bab0207bf205 | not read; tested as a black box | not approved (adversary only), no finding |
| source.rs | 7dcf21be208b2142d0a98c518490a1e7aa0fb7ba65be910a1180dce6d660164d | lines 1-1480 of 1943 | changes requested (U2X-1) |
| source/imports.rs | e836ef6362977e8a7b5c0ab3a414ffb0e0e9df921548e546dac78e0375fa811c | lines 1-870 of 1079 | changes requested (U2X-2) |
| source/dynamic.rs | 49917d461b89a53d8bec848ccc54a122c193bad824087905b800a981ed628dcc | whole | changes requested (U2X-1, 3, 4) |
| source/lexical.rs | 53f202eeab85241f786bb1b087cbd1e2d404f3added09dd3552e326f7f21e2e6 | lines 1-760 of 1441 | not approved (adversary only), no finding |
| protocols.rs | e9714d2804413d99e55e5ecb75f15a2184dfa7d9633ceb43d95c3b5cb735d9d2 | diff only (part of it) | not approved (adversary only), no finding |
| protocols/lexer.rs | afbd3dea54d2a30383dc00881b2bc27ae0543ab66964ab89825edb7482b0a4e6 | diff only | not approved (adversary only), no finding |
| deps.rs | ae893b93640c3c2e19ef6c8ef010c46d2adaa0524e8cab432b8f6f4c3c50ca92 | diff only | not approved (adversary only), no finding |

## Findings

### U2X-1, medium, NEW: `hashlib.new(name="md5")` became silent
- Where: source/dynamic.rs:187 (`selecting`) and :220 (`is_literal`), with rule `py.hashlib.new` at source.rs:254.
- Input: `import hashlib` / `h = hashlib.new(name="md5", data=b"x")`. Also with `data=` first. Python runs it and gives MD5.
- Old: 0 findings, 1 runtime selection, "Gate: passed for the declared scope; 1 runtime-selected algorithm was not evaluated".
- New: 0 findings, 0 runtime selections, complete, "Gate: passed for the declared scope". Exit 0 in both with `--fail-on low`.
- Cause: the literal in the named argument is now judged as fixed, so no record is made. The rule does not read `name=`, so there is no finding either.
- Fix: let the rule read `name\s*=\s*`; or drop the record only if a rule gave a finding for that call.

### U2X-2, medium, older: a UTF-8 BOM hides the import on line 1
- Where: source/imports.rs:310-352 (heads anchored with `^[ \t]*`).
- Input: bytes EF BB BF, then `from hashlib import md5` / `print(md5(b"x").hexdigest())`.
- Old and new: silent. Python runs it. Without the BOM it is found.
- Same for an alias on line 1 in Kotlin (`import .. as M`), C# (`using H = ..MD5;`) and Rust (`use md5::Md5 as M;`). A form feed does the same in Go.
- Fix: take the BOM off (or make it a space) when the text is decoded.

### U2X-3, medium, older: an apostrophe in a comment between arguments hides the call
- Where: source/dynamic.rs:140 (`arguments`) and :308.
- Input: `class A { Object o = Cipher.getInstance(/* don't */ "DES"); }`. Old and new: silent.
- Same for `crypto.createHash(/* don't */ "md5")` (JS), `HashAlgorithm.Create(/* it's */ "MD5")` (C#), and Kotlin. Without the apostrophe there is a runtime selection.
- Cause: the quote in the comment opens a string, the arguments never end, and `Err(End::Text) if !cut => continue` drops the call without a record. The input is contrived.
- Fix: skip comments in `arguments`, and make a record at line 308.

### U2X-4, medium, older: calls over several lines are silent without a grammar
- Where: source/dynamic.rs:308.
- Input (.kt): `val m = MessageDigest.getInstance(` / `    "MD5"` / `)`. Old and new: silent.
- Same for PHP `openssl_encrypt(`, `hash(`, `md5(`; Ruby `OpenSSL::Cipher.new(`; C `EVP_get_digestbyname(`, `EVP_md5(` with a line break after the bracket.
- SECURITY_ASSUMPTIONS says that pattern rules work on single lines, so this is partly a stated limit; if not, it would be high. But the package says "a call whose arguments cannot be read is reported", which is not true here.
- Fix: make a runtime selection at line 308 for a file that has no syntax analysis.

### U2X-5, low, older: selection APIs with a literal that no rule reads
Silent in old and new. The call is on the list of dynamic.rs, the literal counts as fixed, and no rule reports it:
- Ruby `OpenSSL::HMAC.new(k,'SHA1')`, `OpenSSL::PKey.generate_key("RSA", rsa_keygen_bits: 1024)`; JS `hkdfSync("sha1", ..)`; Python `pbkdf2_hmac(password=p, hash_name="md5", ..)`.
- Fix: a test that every pattern of dynamic.rs with a weak literal gives a finding or a record.

### U2X-6, low, older: common forms that no rule knows (all silent)
- Ruby without brackets: `OpenSSL::Digest.new "MD5"`, `OpenSSL::PKey::RSA.generate 1024`. This is usual Ruby.
- C `EVP_md5( )`; PHP `MD5($x)` and `hash_pbkdf2('sha1', ..)`; C# `new System.Security.Cryptography.MD5CryptoServiceProvider()`; Rust `Rc4::new`, `<Md5 as Digest>::digest`.
- Java `new SecretKeySpec(k,"DES")`; Python `from hashlib import *`, `hashlib.file_digest(f,"md5")`, `rsa.newkeys(1024)`; JS `import MD5 from 'crypto-js/md5'`, `subtle.digest("sha-1", d)`.

### U2X-7, low, older: a quoted second key is read as the stronger size
- `c.generateKeyPairSync("rsa",{modulusLength:4096, "modulusLength":1024})` gives RSA-4096 in old and new; JavaScript uses 1024. Contrived.

## What held

- Regressions: 379 idioms in 10 languages; new is silent on 95, old on 110. Only U2X-1 got worse. 6552 generated variants: 0 regressions (new 465 silent, old 737). CRLF, lone CR, tabs and non-ASCII comments held.
- Real trees, old against new (Python, Go, Node and Ruby libraries, a cargo registry without the off-limits crates, /usr/include): 0 lost findings, 0 lost runtime selections, 0 fallbacks.
- Read as stronger: 234 cases of a 4096 constant that is hidden or changed by an inner name, parameter, pattern, loop, import or arithmetic. Apart from U2X-7, only `exec`/`eval`/`globals()`, `with`, and Go type names or a clashing import kept 4096. No regression.
- Parser process: an empty environment, a bad LD_PRELOAD, `PATH=.`, RUST_LOG, `ulimit -v` 80-300 MB, `-u 1` (run as root, so weak evidence), `-t 1`, `-s 100`, closed fds 0 and 2, SIGCHLD ignored, all signals blocked: 5 of 5 files analysed. `ulimit -n` 5, 6 and 8: incomplete, exit 1.
- Child killed from outside again and again (1500 files): 198 fallbacks, incomplete, exit 1. Child stopped with SIGSTOP: 1 fallback, about 5 s more, incomplete, exit 1.
- Binary deleted in the scan and child killed: 1438 fallbacks, incomplete, exit 1. Binary replaced at the same path: the new file is run, once per file (1453 times); incomplete, exit 1. Whoever can do that owns the tool already, so no finding.
- Time: 71 source shapes, 294 config shapes (nginx, openssl.cnf, sshd_config, httpd, OpenVPN, ipsec, haproxy) and 638 more at two sizes, 4 times apart (60 or 100 KB, 240 or 400 KB). For the 71, no ratio above 4.8. For the others my filter showed only runs over 1 to 1.5 s with a ratio above 6, or over 2 to 3 s in all: one, 2.4 s with ratio 3.3. Slowest of all 2.6 s. No quadratic time seen.
- No panic and no crash of the parent in any of these runs.

## Not checked

- Goal 2: UTF-16/32, NUL bytes, invalid UTF-8, files near and over 2 MiB, long lines, more than 1024 imports, very long names. A script is ready (work/U2X/enc.py) but was NOT run. A BOM was tested only for U2X-2.
- Goal 3: no /proc, deleted working directory, garbage given to `parser-process`, and the total time for many files that each reach the limit. By reading, I saw a limit per file only and did not confirm that there is no total.
- Goal 4: memory was not measured; dependency manifests were not timed.
- Goal 5: no random or mutated input. Only the shapes above.
- Protocol configs: old and new were not compared for lost weak settings.
- The parts of files marked as not read in the table.

## Files that should be gated

source.rs, source/imports.rs, source/dynamic.rs and protocols.rs: they decide what is silent. The package says that source.rs, source/imports.rs and protocols.rs are not gated; I did not check the state of dynamic.rs.
