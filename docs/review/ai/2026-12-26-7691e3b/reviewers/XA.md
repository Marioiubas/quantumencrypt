# XA: adversary report on the tenth candidate (7691e3b)

## 1. Role and files
I am an AI reviewer. Reviewer and author may be the same family of model. My role was adversary: I give findings and what held, no approval.

| File (src-pin/crates/) | SHA-256 | Read |
|---|---|---|
| aegisq-core/src/untrusted.rs | 7b16637894bfbd57ac7270fa9e153d45d5ac169d1dc0e5d6b9d74450e3147329 | in part (module text, public functions, `Context`, `excerpt`, part of the reader); the rest tested as a black box |
| aegisq-core/src/clock.rs | cac7a037bd8a2981b659b092a451efcda518e97c0de7a6cf4481912c56b62f0d | in full, with `guarded_file`, `Before`, `guarded_quietly` and `ast/process.rs` |
| aegisq-discovery/src/source.rs | 432fd59846a4563e98609cbc161d3e1c1e043437a1e9f4166becd467bfb852b2 | in part (scan loop, windows, segments; not the rule tables) |
| aegisq-discovery/src/source/lexical.rs | a0b7566bcbe33f05db0c7bc4c675beeb5a0b4807e10912457382d0a4bddf39bc | nearly in full (not the tests) |
| aegisq-discovery/src/source/imports.rs | e9876894033d492e7b652738bbe51bb6b0db10c053877eef22224c9c46af71f0 | mostly (not the Rust reader, `qualify`) |
| aegisq-discovery/src/source/dynamic.rs | 2ed6d772791f11bf465f02ca70b6d08a0ff5e2945d7bb9ac44ab6359fac4c3f1 | in part (`calls_in`, `scan`) |

Every finding below behaves the same in 328392d: all are older. No call that old reported was missed by pin in about 30,000 generated files.
"RT" = the call is listed as "selects its algorithm at run time ... unknown, not safe"; the gate still says `passed-for-declared-scope`.

## 2. Findings

### XA-1, medium, older, list A: Python import continued with a backslash is lost in a file with CRLF
`source/imports.rs`, `Reader::skip`: `[b'\\', b'\n', ..] if Python`. `line_ends` changes only a lone `\r`, so `\` CR LF is not skipped.

    printf 'from hashlib import sha256, \\\r\n    md5\r\nx = md5(y).hexdigest()\r\n' > h.py
    printf 'import os, \\\r\n    hashlib as h\r\nx = h.md5(y).hexdigest()\r\n' > i.py

`scan --fail-on low`: no finding, no RT, `complete: true`, `passed-for-declared-scope`, exit 0. The same files with LF: MD5 is reported. Ordinary code in an ordinary Windows checkout, and the result is a false pass.
Fix: accept `\\\r\n` too (or bring CRLF to one form before the imports are read, keeping offsets).

### XA-2, medium, older, list A: a `#` comment inside a wrapped PHP call hides the call
`source/lexical.rs`: `slashes(Php)` is true, so `without_tail`, `quoted`, `Lexer::run`, `texts` and `tight` know only `//` and `/* */`. `Comments::strip` does know `#`. After the join, the comment's text stands before the argument, and a bracket or quote in it also changes the count.

    <?php
    openssl_sign(
      $d, # data
      $s, # sig :(
      $k,
      OPENSSL_ALGO_MD5);

No finding, no RT, complete, passed. Also missed, but listed as RT:

    <?php
    $enc = openssl_encrypt(
        $data,
        # the cipher
        'des-ecb',
        $key
    );

and `hash(\n # legacy\n "md5",\n $x)`. With `//` in place of `#` all are found.
Fix: one function that says what starts a comment in each language (PHP: `//`, `/*`, and `#` not followed by `[`), used in all of these places.

### XA-3, medium, older, list A: a password given to a builder method `with...` is shown
`untrusted.rs:1275` and `:2712`. `setPassword("x")` and `.password("x")` are masked; `.withPassword("x")` is not. Nor are `withToken`, `withSecret`, `withApiKey`, `withAccessToken`, `with_password`, `WithPassword`.

    val c = Foo().withPassword("tiger-lily").digest(MessageDigest.getInstance("MD5"))

Evidence in JSON: the line with `tiger-lily`. The same in Java and Python. The name marks the value as secret, and this is the usual form of Java and Kotlin builders. It is not one of the written limits ("nothing marks it"). A random-looking value is still masked by rule 5, which is why this is medium and not high.
Cause: the rule for setters at line 2712 names `with` next to `set`, `use` and `add`, so masking is intended. But it first asks `named_secret(name)`, and `named_words` (line 1275) says No for every name with the word `with` in it, because of cipher suites such as `TLS_RSA_WITH_SEED_CBC_SHA`. The `with` of line 2712 can never take effect.
Fix: in line 1275 let `with` count only when it is not the first word; add a test with `withPassword`.

### XA-4, medium, older, list A: secrets in an array or braces with a C declarator are shown
    static const char password[] = {"tiger-lily"}; const void *md = EVP_md5();
    const char *passwords[] = { "admin", "tiger-lily" }; EVP_md5();
Both are shown, also `char *password[2] = {...}` and `std::string passwords[] = {...}`. `password[] = "x"`, C# `string[] passwords = {...}`, and lists in Python, JS and PHP are masked. So the `[]` between the name and `= {` loses the name.
Fix: carry the name over `[...] =` to the brace.

### XA-5, low to medium, older, list A if XA-2 is changed (same function): `//` inside a block comment cuts the line
`lexical.rs`, `without_tail`: it looks for `//` outside quotes, not outside `/* */`. A URL in a comment is enough:

    val s = Signature.getInstance(
        /* https://x.y */
        "SHA1withRSA")

    md = EVP_MD_fetch(NULL, /* see https://x.y/z */
        "MD5", NULL);

The `*/` is cut off, so the rest counts as comment. No finding; these are listed as RT. In calls that have no RT pattern (Scala/Java-style `new SecretKeySpec(k, /* https://x */\n "RC4")`, PHP `openssl_sign`) nothing is said at all.
Fix: skip block comments in `without_tail`.

### XA-6, low, older, list B: a blank line or a comment between a name and its value
- `foo({ password:\n\n "tiger-lily", h: crypto.createHash("md5")})`: shown (a blank line ends the name). `=>` in PHP holds.
- `{"password", /* a */ "tiger-lily", EVP_md5()}`: shown; without the comment it is masked.
- A ternary, a sum or a nested call that goes on over lines, with the finding on the line of the last literal: `password =\n x ?\n "a" :\n "tiger-lily"; md5($x)`: the last literal is shown.

Uncommon, since the finding must be on the same line. Write down.

### XA-7, low, older, list B: positional credentials
Shown when word-like: `auth=("bob", "x")`, `HTTPBasicAuth("bob", "x")`, `new NetworkCredential("bob", "x")`, `DriverManager.getConnection(u, "root", "x")`, `new PDO(d, "root", "x")`, `mysqli_connect(h, "root", "x")`, `smtp.login("bob", "x")`; also `case "x":` in a switch over a password, `["x"].includes(password)`, `define('AUTH_SALT', 'x')`. It fits the written limit in spirit; name these forms there. A UUID (some services use one as API key) is shown when no name marks it.

### XA-8, low, older, list B: other plain calls missed with "complete" and without RT
- C, outside any bracket: `EVP_\` newline `md5();` (it is found inside a bracket).
- Kotlin/Scala: a blank line, or a whole-line `/* */` comment, between `MessageDigest` and `.getInstance("MD5")` outside a bracket. A `//` comment there is fine.
- Go: a second import on a line, `import "fmt"; import m "crypto/md5"`.
- C#: `using M =` with the class on the next line, or after `namespace N {` on the same line.
- Kotlin: ``import java.security.MessageDigest as `MD` ``; Scala: `import java.security.{MessageDigest => MD}`.
- Java: `import static java.security.MessageDigest.*`.
- Python: `hashlib.` with `md5` in full-width letters and a plain `import hashlib`. For an imported name the file counts as incomplete, here it does not.
- JS: `const { createHash: h = x } = require("crypto")`, `crypto["createHash"]("md5")`.

## 3. What held
- Pin against old: 10,778 files (each gap of about 40 calls in 11 languages, with 15 to 25 kinds of space, break and comment, LF and CRLF), 14,580 files (calls after 0 to 50 lines in an open bracket, with odd quotes, brackets, heredocs, and lines of up to 2100 bytes), 3,726 files (comments between arguments, also at the edge of 16 lines), 894 files (imports, aliases, BOM, UTF-16, lone CR, no final line end). Reported by old and not by pin: 0. Reported by pin only: 432, 2277, 522 and 0.
- In the long-bracket set pin missed 0 of 14,580; old missed 2,277.
- Masking: 19,313 lines (25 kinds of token, 43 secret names in 43 forms, 9 languages) in text, JSON, SARIF, CBOM and Markdown; 206 hand-written lines; 13,500 generated files with calls and secrets over several lines. New leaks against old: 2, both the comment form of XA-6 (old showed only the first part of the bracket). Of all known token prefixes, JWTs, hex and base64 keys, none was shown whole in this run.
- Time: 40 repeated shapes at 200 KB, five of them at 800 KB, and about 1500 random repeated shapes of 60 to 150 KB: the slowest took 4.9 s, in the parser's own time limit, and was reported as incomplete. `md5(\n$x),\n` repeated in one bracket, 800 KB: 5.5 to 6.2 s against 1.6 to 1.8 s in old (new since 328392d, about linear, many findings; information only).
- Clock: `limited` puts the outer end back on return, panic and time-up, and moves it by the time spent inside. `unlimited` loses its value when it unwinds, but the `limited` around it sets it again. No `tick` runs in the initialiser of a `static`. The one `LazyCell` it can unwind through (`Context`) is dropped with the file. `Before` puts depth, counts and AI assets back. The parser process is asked through a call without a tick, so no late answer can be taken for the next file. Found nothing wrong.

## 4. What I did not check
The rest of `untrusted.rs` line by line, a real file that runs for 120 s, `with_panics` (fuzz only), `experimental-helpers`, notebooks, `scan --ai`, and secrets in warnings. A secret in a file's name is shown (`password=tiger-lily.py`); that is a written decision (`safe_warning`).

## 5. Verdict
- aegisq-core/src/untrusted.rs: changes requested (XA-3, XA-4)
- aegisq-core/src/clock.rs: no fault found (as adversary I give no approval)
- source.rs, dynamic.rs (not gated): no fault with its cause there; lexical.rs (XA-2, XA-5) and imports.rs (XA-1), not gated: changes requested
