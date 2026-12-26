# XU - adversary report on `untrusted.rs`

> **This is an AI review. No human reviewed anything recorded here.** Reviewer and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security. This is the report of one reviewer as it was given; the lead's decisions are in the report of the unit.

**Role and scope.** Break-only review of `crates/aegisq-core/src/untrusted.rs` at the pin b6f67ba,
SHA-256 `aca36ec07c8f381385a3661fd50589840048462c1572427f939b408e10fa500b`.
Read in full: about lines 1-900, 1518-2700, 5200-5560 (masking entry points, named values, commands, shell words, literals in
literals, code passes). The changes against 7691e3b were read only as far as the first half of the diff. The `Reader`
(lines 2709-5200) was tested as a black box, not read.

## Checked

| What | How | Result |
|---|---|---|
| Panics | Harness with `catch_unwind`, built with debug assertions and overflow checks, 4 runs of about 60 s. 222,791 mutated texts (multi-byte and invisible characters, quotes, backslashes, options, `$`, brackets, cut pieces). Each went through `redact`, `redact_from`, all `safe_*`, Markdown/SARIF/JSON/terminal output, `is_shown_constant`, and `Context::redact` with up to 10 windows. | 0 panics |
| Regressions, one line | About 870,000 mutated realistic lines, old against new, word-like and random secrets | XU-1, XU-3 and trivial forms; about 85,000 lines better than old |
| Regressions, `Context` | 120,000 texts of several lines (CRLF, BOM, U+00A0, tabs, broken calls and commands), old against new | 0 regressions, about 10,500 better |
| Secret stays masked in another setting | 60,000 lines with a prefix, a suffix, nested or escaped | 0 regressions, 4,749 shown (13,903 in old), see XU-2 |
| Real calls, commands, settings | 609 hand-written lines through `redact`; 468 of them also through `aegisq-new scan`, each in a file per language | see findings |
| Output formats | json, cbom, sarif, markdown, text. In my samples the secret text was only in json and cbom, the others did not have it. There is no html format in this build. | - |
| Time of one excerpt | About 10,000 repeated patterns of 4,600 bytes | worst 13.4 ms (old 6.0 for the same); sum of all about the same as old |
| Time and memory of a scan | 29 file shapes, most to 1 MB, three to 2 MB (deep brackets, quotes, `&quot;`, commands, invisible characters, one line) | linear in size; worst 9.3 s for 1 MB (old 7.7), 2 MB at most 6.4 s; memory like old. Worst ratio: lines of `openssl -[-[...`, 3.2 s against 1.2 s |

## Findings

### XU-1 - medium, older with a space, new with a tab - list A (small fix)
An unquoted value after `password:` that has a `=` in it is shown, whole or up to the `=`.
- Where: `named_values`, `padding` and `typed` (lines 1584-1591), with `after_type`.
- Input (a.py): `hashlib.md5(x)  # password: Sommer2024=x9`, and `hashlib.md5(x)  # password: tigerlily=, rotate`.
- Observed in `scan --json`: both lines unchanged. Old does the same with a space. With a tab after the colon old gives `[REDACTED]`
  and new shows the value: new turns tabs into spaces first (`plain_blanks`), so the tab no longer stops `after_type`.
- Also by `redact` alone: `{password: aHVudGVyMg=, a: b}`, `{password: tigerlily=}`; `password: tiger=lily99` gives `tiger=[REDACTED]`.
- Expected: masked. YAML and logs write generated passwords and short base64 this way.
- Cause: the text before `=` is taken for a type (`password: str = "x"`). `padding` knows the case only if white space or the end follows.
- Fix: take it for a type only if a literal or a call follows the `=`, or if the word is a type (`is_type_word`); let `,`, `}`, `;`
  and `)` count as an end in `padding`.

### XU-2 - medium, older - list B (or a small fix)
A call that takes a key is not read inside a literal with the other kind of quotation mark.
- Where: `inner_values`: `named_values` and `code_literals` run only `if other` (line 5307), which is not set for plain nested quotes.
- Input: `cur.execute("SELECT DES_ENCRYPT(a, 'tigerlily')", hashlib.md5(x))`;
  `db.query("SELECT AES_ENCRYPT('a','tigerlily')", crypto.createHash("md5"));`; `run('hmac.new(b"tigerlily", m, "md5")', hashlib.md5(x))`.
- Observed in `scan --json`, old and new: `tigerlily` shown. The same SQL without the outer quotes is masked by `redact`.
- Expected: masked, or named under "Limits". The module text promises literals in literals for commands, SQL passwords and headers only.
- Fix: run `code_literals` on the inner text also when a literal holds a quotation mark of the other kind.

### XU-3 - low, new - list B
After `mysql` on the same line, `-srppass` of `openssl` is read as the options `-s -r -p` with the password `ass`, and the real one is shown.
- Where: `command_values`, the `flags` of `mysql` (line 1920).
- Input: `subprocess.run("mysql -pfoo; openssl s_client -tls1 -srppass tigerlily", hashlib.md5(x))`.
- Observed: `-srp[REDACTED] tigerlily`. Old: `-srppass [REDACTED]`.
- Fix: stop `of_mysql` at `;`, `|` and `&`, or leave the word to the other rule when `named_secret` knows the whole option.

### XU-4 - low, older - list B
Calls that take a key or a password at a known place and are not known. Seen in `scan --json`, old and new:
- `PBKDF2HMAC(algorithm=hashes.SHA1(), length=16, salt=s, iterations=1).derive(b"tigerlily")` (the most common one)
- `UsmUserData("bob", "tigerlily", "tigerlily", hashlib.md5())`
- `ActiveSupport::MessageVerifier.new("tigerlily", digest: OpenSSL::Digest::MD5.new)`
- `key.to_pem(OpenSSL::Cipher.new("des-ede3-cbc"), "tigerlily")`, `hash_init("md5", HASH_HMAC, "tigerlily")`
- on the line of another finding: `pymysql.connect("h", "bob", "tigerlily", "db")`, `FTP_TLS("h", "bob", "tigerlily")`,
  `cert.Export(X509ContentType.Pfx, "tigerlily")`, `ctx.load_cert_chain("c.pem", "k.pem", "tigerlily")`, `ssh.connect(h, 22, "bob", "tigerlily")`

### XU-5 - low, older - list B
A fixed salt or pepper that is hashed with a value is shown: `md5('tigerlily' . $password)`, `hashlib.md5(("tigerlily" + password).encode())`,
`Digest::MD5.hexdigest("#{x}:tigerlily")`. The general limit covers it, but this form is the finding itself, so it deserves its own line there.

### XU-6 - low, older with spaces, new with tabs - list B
Words after an unquoted value and then a call with a literal: the value is taken for the start of the call.
- Where: `named_values`, the loop `for _ in 0..3` (line 1611).
- Input: `hashlib.md5(x) # password=tigerlily login("bob")`.
- Observed: `password=tigerlily login("[REDACTED]")`. With a tab before `login`, old masks both and new does not.
- Fix: allow a space in the name of the call only after `new`, `await` or a type.

### XU-7 - low, older - list B
An unpaired apostrophe in a comment earlier on the line turns `'?token=' + 'x'` round:
`const p = "/* it's */"; const u = 'https://h?token=' + 'tigerlily'; crypto.createHash("md5"); // don't` shows `tigerlily`, old and new.

## Suspicious, but refuted
- Nesting, five levels of backslashes, `&quot;`, `\u0022`, `""`, PowerShell backticks, variables between literals: masked at the right place.
- Invisible and wide characters before or inside a secret: no shift of the masked part found.
- `openssl passwd -1 -in tiger,lily`: old masked a part, new shows it. It is the name of a file, so new is right.
- `ssh-keygen -N`, `snmpwalk -A`, `redis-cli -a`, `htpasswd -b` and the like are shown by `redact`, old and new: the documented limit for
  commands the module does not know.

## Not checked
The `Reader` by reading; the second half of the diff; the builds with experimental features; texts longer than 2 MB; images and archives as input.

## Verdict
`crates/aegisq-core/src/untrusted.rs`: **request changes**, for XU-1 only. No panic and no unbounded time or memory found.
