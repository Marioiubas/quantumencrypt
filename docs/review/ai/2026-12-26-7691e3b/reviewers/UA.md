# Review UA: secrets and text cleaning (pin 7691e3b, compared with 328392d)

## 1. Role and scope

I am an AI reviewer. Reviewer and author may be the same family of model.

| File | SHA-256 | Read |
|---|---|---|
| crates/aegisq-core/src/untrusted.rs | 7b16637894bfbd57ac7270fa9e153d45d5ac169d1dc0e5d6b9d74450e3147329 | in full (5535 lines), and most of the diff |
| crates/aegisq-core/src/clock.rs | cac7a037bd8a2981b659b092a451efcda518e97c0de7a6cf4481912c56b62f0d | in full |
| crates/aegisq-discovery/src/source.rs, source/dynamic.rs | - | only the callers of `Context` |
| crates/aegisq-core/src/untrusted/tests/ | - | only searched |

Tools: `h/` and `ho/` are small programs over the core crate of pin and old
(`l`: `redact` of each line; `b`: `Context::redact` of each line of a block;
`m`: `mask_secrets` with its time). Also the built `aegisq-pin`. "Shown" below
means that the secret `tigerlily` is readable in the evidence.

## 2. Findings

### UA-1 (medium, older; in part a half-done new form): a command in a string of source code shows its secret when the value is in escaped quotation marks. List A.

File: untrusted.rs, `secret_spans` (about lines 580-597), `command_values`,
`Commands::value`, `word_value`, `quoted_value`.

Input `t3/a.js` (each line also has a weak call, so it is evidence; scanned with
`aegisq-pin scan t3 -f json`):

    system("openssl enc -des3 -k \"tigerlily\" -in f"); crypto.createHash("md5");
    system("openssl dgst -md5 -hmac \"tigerlily\" f"); crypto.createHash("md5");
    system("openssl passwd -1 \"tigerlily\""); crypto.createHash("md5");
    system("curl -u \"admin:tigerlily\" --ciphers RC4-SHA"); crypto.createHash("md5");
    system("curl --user \"admin:tigerlily\" --ciphers RC4-SHA"); crypto.createHash("md5");
    system("sshpass -p \"tigerlily\" ssh -c 3des-cbc h"); crypto.createHash("md5");
    system("sshpass -p\"tigerlily\" ssh -c 3des-cbc h"); crypto.createHash("md5");
    system("mysql -uroot -p\"tigerlily\" -e 'select md5(1)'"); crypto.createHash("md5");
    exec('openssl enc -des3 -k \'tigerlily\' -in f'); crypto.createHash("md5");

Observed at the pin (evidence in the JSON report):

    system("openssl enc -des3 -k [REDACTED]"tigerlily\" -in f"); ...
    system("openssl dgst -md5 -hmac [REDACTED]"tigerlily\" f"); ...
    system("openssl passwd -1 \"tigerlily\""); ...
    system("curl -u \"admin:tigerlily\" --ciphers RC4-SHA"); ...
    system("sshpass -p [REDACTED]"tigerlily\" ssh -c 3des-cbc h"); ...

The same holds for `-K`, `curl -u admin:\"x\"` and `mysql -p\"x\"`. In five of
the forms only the backslash is replaced, so the report says `[REDACTED]` and the
whole secret stands after it. 328392d shows the secret in all of them too. The
attached form `sshpass -p\"x\"` is among the forms that this candidate newly reads.

Cause: for text with escaped quotation marks, `secret_spans` runs `named_values`
and `code_literals` over `escaped_quotes(s)`, but not `command_values`. The word
of the option then is the backslash alone. The tests in `untrusted/tests/tenth.rs`
have `'...'` inside `"..."` only.

Why it matters: these commands are read in strings of source code (shell files
have no rules), and escaped quotation marks are an ordinary way to quote there.
It is not "high": the command string alone gives no finding, so another
cryptographic call has to be on the same line, and a random-looking value is
masked by rule 5.

Suggested fix: also run `command_values(&inner, &mut inside)` in that block.
I tried this line in a copy: 11 of the 13 forms that showed the secret are then
masked. Two remain: `curl -u admin:\"x\"` and `mysql -p\"x\"`. For them, take a
quotation mark after the spaces that `escaped_quotes` leaves, or make a value that
begins with backslashes and a quotation mark a quoted one. I did not run the
crate's tests with the change.

Why A: the module text says that the values of these options are masked, does not
name this as a limit, and the output looks redacted when it is not. The fault is
in the way that the rules are applied and not a missing option. The change is in
code that the fuzz campaign runs.

### UA-2 (medium, older): `curl -u` shows a password after a variable, and one of digits. List B.

    curl -u $USER:tigerlily https://x       shown
    curl -u ${USER}:tigerlily https://x     shown
    curl -u admin:12345678 https://x        shown
    curl -u :tigerlily https://x            shown

`word_value` gives up at a leading `$`, although the secret is after the colon
(`-u "$USER:tigerlily"` is masked); `Takes::User` wants a character that is no
digit; `Commands::value` refuses a value that starts with `:`. Fix: for
`Takes::User`, look at the text after the colon only, and let digits stand only
where the command is not curl. B: write down, if it is not fixed with UA-1.

### UA-3 (low, new form that is incomplete): `PWD={...}` with `.`, `(`, `[`, `{` or a quotation mark in it. List B.

    "Driver={ODBC};UID=sa;PWD={P@ssw0rd1};DES"    masked (new)
    "Driver={ODBC};UID=sa;PWD={P@ss.w0rd1};DES"   shown
    "Driver={ODBC};UID=sa;PWD={P@ss(w0rd1};DES"   shown
    "Driver={ODBC};UID=sa;PWD={tiger}}lily};"     PWD={[REDACTED]}}lily};

`named_values`, the block "UID=sa;PWD={x};". Braces are used in ODBC just for
such characters, and `}}` stands for one `}`. 328392d shows all of them. Fix:
refuse only what is a plain expression (`{cfg.password}`, `{f(x)}`), not every value
with such a character.

### UA-4 (low, older): the rest of a word after `,` `;` `)` or an escaped quotation mark is shown. List B.

    curl -u admin:tiger,lily x      -> curl -u admin:[REDACTED],lily x
    sshpass -p tiger\'lily ssh      -> sshpass -p [REDACTED]\'lily ssh
    subprocess.run(["mysql","-pP@ss w0rd"]) -> "-p[REDACTED] w0rd"

`word_end` stops there. A list needs `,` and `)` as ends, a shell does not. In the
last case the quotation mark before the option is not used (`pass:` does use it).

### UA-5 (low, older): spellings that the programs take and the rules do not. List B.

- `openssl enc --k x`, `openssl dgst --hmac x`: openssl takes two hyphens for any option.
- `openssl kdf -kdfopt key:x`, `-kdfopt secret:x`, `-kdfopt hexkey:x` (`-macopt` is known).
- `sshpass -vp x`, `sshpass -vpx`, `sshpass -v -p123456`.
- `mysql -p@x`, `mysql -p_x`, `mysql -NBpx`: the value has to start with a letter, digit or quotation mark.
- `curl '-u' 'a:x'`, `--oauth2-bearer x`, `--cert c.pem:x`, `-E c.pem:x`, `-b "session=x"`.
- `EXPECT_STREQ("x", password)` (while `EXPECT_EQ` is read), `expect(password).to eq "x"`,
  `assert_equal "x", user.password`, `memcpy(aes_key, "x", 9)`.
- `grant ... identified by x` in small letters.

The limits in the module text say "only the options that the module knows". It
should say that these spellings of known options are not read.

### UA-6 (low, new): in tests and tables the algorithm of a hash is masked. List B.

    assert_eq!(password_hash, "md5");              -> "[REDACTED]"   (328392d: "md5")
    assert_eq!(password_scheme, "MD5-CRYPT");      -> "[REDACTED]"   (328392d: shown)
    { "password_hash", "md5" }                     -> "[REDACTED]"   (328392d: shown)
    matches!(password_hash, "md5" | "sha1")        -> both masked    (328392d: shown)

The module text says that `password_hash = "md5"` names an algorithm and stays.
The new paths (`,` in `Reader::read`, and `is_paired` in `Reader::literal`) set
`Named::Secret` without looking at `HASH_WORDS`. Only the excerpt loses the name:
the finding keeps its algorithm. Fix: use `says_hash` there, as `named_values` does.

### UA-7 (info, new): an escaped space makes a value with a bracket after it visible. List B.

`x --password tigerlily\ strcmp(` is shown, 328392d masks `tigerlily`: `word_end`
now goes on after `\ `, and then `value.contains('(')` says that it is code. It is
the only regression of this kind that the generated lines gave, and it needs an
unusual line.

### UA-8 (info, new): `Context::redact` reads the rest of the line for each excerpt. List B.

`command_before` calls `before_comment` with the whole line from `at` on (five
searches). With a line of 800 KB an excerpt takes 2.8 ms, 328392d 1.7 ms; at 4 KB both
about 1 ms. Files are at most 2 MB and the callers limit the excerpts of a line, so
no scan was slow (1 s for a line of 1 MB). Cutting the line at some hundred bytes
would end it.

## 3. What held

- Pin against old on about 235 000 generated lines and blocks of code-like tokens:
  the pin showed more in 6 of them. Two are UA-7; the others are nonsense lines without
  a real form. It showed less in more than 1300.
- The 128 000 blocks among them ran in a build with overflow checks and debug assertions: no
  panic, no slice in a character.
- 14 special characters (zero width space, soft hyphen, BOM, tag, U+2028, U+00A0,
  U+3000, combining, emoji, NUL, escape ...) at each place of 210 masked lines: none
  showed a secret that 328392d masked. Invisible characters never showed one (328392d:
  2055 of 9264). U+00A0 and the like do so only where they change a name or a value.
- Masking twice gives the same as once for 253 real lines. Of 35 000 generated ones,
  523 differ by more than white space at an end; the second pass never showed more.
- An excerpt from each offset of a line, with the whole line as the context, did not
  show the secret of any line that is masked as a whole.
- Time: 34 repeated patterns aimed at the new rules (100 and 200 KB) and 700 random
  ones (300 and 600 KB): no growth beyond linear that a pattern repeated.
- Line continuation with `\`, lists over lines, `.arg()` chains, comments between, and
  getters over lines are masked, but for a value alone on the line after `-k \` or `-u \`.
- `clock.rs`: the end of the outer clock is restored after a normal end and after an
  unwind, and a time-out in the making of `Context` drops it with its file.

Not checked: the figures of the table for random text, `safe_identifier` and the
Markdown, SARIF and JSON writers beyond reading, the crate's own tests (not run),
and excerpts in lines with more than 40 bytes before the secret from each offset
(stopped for lack of processor time).

## 4. Verdict

`crates/aegisq-core/src/untrusted.rs`: **changes requested** (UA-1).
`crates/aegisq-core/src/clock.rs` is not gated here; nothing found in it.
