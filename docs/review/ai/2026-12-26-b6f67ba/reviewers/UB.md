# UB: crates/aegisq-core/src/untrusted.rs at b6f67ba

> **This is an AI review. No human reviewed anything recorded here.** Reviewer and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security. This is the report of one reviewer as it was given; the lead's decisions are in the report of the unit.

SHA-256 `aca36ec07c8f381385a3661fd50589840048462c1572427f939b408e10fa500b`, 6286 lines, read in full; the changes against 7691e3b were read again through the diff. The tests under `untrusted/tests/` were not read or run.

**Verdict: approve.** No high or medium finding. Four low findings and two notes, all list B. One of them (UB-2) is partly a regression.

## What was checked
- Every range that is pushed; the mapping of offsets in `Visible::whole`/`place`, `without_quotes`, `escaped_quotes`, `plain_blanks`, `plain_spaces`; every condition that shows a value.
- One-line grid: about 115 forms x 38 shapes of secret, old against new: 471 better, 1 shown that was masked (refuted below).
- 180,000 generated lines (the forms in `sh("...")`, JSON, `&quot;`, doubled quotes, tabs, U+00A0, line continuations, comments): 24,481 better, 10 worse. All 10 came from the tab wrapper; the causes are UB-1 and UB-2.
- 9,000 generated files over several lines through `Context::redact`, line by line (CRLF, BOM, zero-width characters, wide spaces, comments, blank lines): 1,477 better, 2 worse, both a documented limit.
- 168,730 real lines from this machine's cargo registry and system files: 4 differ, none of them a new leak.
- Panics: about 141,000 random texts through `mask_secrets`, `redact_from`, `safe_identifier`, `safe_message` and `Context`, built with overflow checks and debug assertions: none.
- Time: about 60 repeated patterns at 40/160 KB, 16 more at 200/800 KB, for masking and for `Context`: about linear at the larger sizes. Worst excerpt of 4 KB in a grid of 784 patterns: 12.6 ms (old 2.9 ms for the same text); the whole grid 1.38 s against 1.06 s. Memory was reasoned about (`MAX_PLACES`), not measured.
- The head comment's examples and its table of random text (own sample, 6 of the 8 classes; Z85 with my own alphabet string): shares near those stated.

## Findings

### UB-1, low, older, list B: a value without quotes is shown when a call with a literal follows on the line
`named_values`, lines 1611-1645. The callee may contain spaces, so `tiger9lily run(` is read as a call around the value; only the call's literal is considered and the value itself is skipped.
- Input (Java): `Cipher d = Cipher.getInstance("DES/ECB/PKCS5Padding"); // DB_PASSWORD=tiger9lily run("x")`
- Observed in the report of `aegisq-new scan`, and of old: `DB_PASSWORD=tiger9lily` in the evidence. Expected: masked.
- Also `password: tiger9lily md5("abc")`. Only names, spaces and `. : [ ] &` may stand between, within 64 bytes: `=`, `/`, `;`, a comma or a quote prevents it.
- Fix: accept a space in the callee only after a known word (`new`, `await`) or beside `.`/`(`; otherwise go on to the unquoted value.

### UB-2, low, older with a space, NEW with a tab, list B: the part of a value before `=` is shown after a colon
`named_values`, lines 1584-1594, with `after_type`. `Tr0ub4=dor` is read as a type and its default. `padding` covers only a `=` at the end.
- Input: `<TAB>Cipher d = Cipher.getInstance("DES"); //<TAB>db_password:<TAB>Tr0ub4=dor`
- Observed (scan): new `db_password: Tr0ub4=[REDACTED]`, old `db_password: [REDACTED]`. With a space instead of the tab both show `Tr0ub4=`. The new `plain_blanks` makes the two alike.
- Together with UB-1 the whole value is shown: `DB_PASSWORD: Tr0ub4=dor and hashlib.md5("x")` (old too).
- Fix: without white space before `=` and without a quote after it, treat the text as the value.

### UB-3, low, older, list B: a PIN of up to five digits without quotes is shown
`is_algorithm_text` (line 6002) takes up to five digits for a size; used at lines 1756 and 1975.
- `pkcs11-tool --login --pin 1234 --sign`, `pin: 1234`, `password: 48213` are shown; `pin = "1234"`, `PIN=1234` and six digits are masked. `redact` only, not reproduced in a scan.
- The head comment says "sizes stay" but rule 3 says "whatever it looks like"; a PIN is not named as a limit.
- Fix: do not apply the size exception to digits alone when the name is `Named::Secret`; or document it.

### UB-4, low, older, list B: undocumented forms that are shown
`redact` only, not reproduced in a scan.
- A quoted option value of `openssl`/`sshpass`/`mysql` in a shell text that starts with `+` or `.`: `openssl enc -k '+tigerlily9'` (`quoted_value`, lines 2474-2478, takes the quote for a closing one). In `os.system("curl -u bob:'+tigerlily9' ...")` new masks it and old did not.
- `--password /tiger9lily`, `--password ~tiger9lily` (line 1977).
- A weak password with `pass` or `secret` in it, in braces: `{"password", "secret123"}`, `PWD={MySecret2024};` (lines 1785, 4973).
- `password\u003dtigerlily9` (`=` or `:` as a JSON escape; only quotes are decoded).
- A chain that goes on on the next line: `KeyStore.getInstance("JKS")` and then `.load(in, "tigerlily")`, through `Context`.

### Notes (info)
- `["mysql", "-p", "mydb"]` becomes `"-p[REDACTED]", "mydb"`: an empty range is pushed (`attached`, lines 2269-2274), so the output shows a secret that is not there. Older.
- Ranges past the secret (for example up to `&quot;`) hide a little more than needed; no harm.

## Suspicious, but refuted
- `curl -u "$U:%tiger9%"` was masked and is shown now: `%NAME%` is a variable of Windows, and the user is a variable too. Intended.
- `AES.new("serpent")` after a BOM is shown now: the BOM hid the call's name before; the head comment documents this limit.
- Doubled, numbered and nested quotes, `$v` in place of a variable, multi-byte text: the ranges map back correctly.
- Possible quadratic time in `literal_end`, `interpolation`, runs of backslashes and unclosed literals: not seen in the measurements.

## Not checked
The author's tests; a long fuzz run; peak memory; the callers of this module, beyond a list of them.
