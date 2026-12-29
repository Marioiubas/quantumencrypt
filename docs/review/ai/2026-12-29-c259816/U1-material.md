# U1: the masking rules (`untrusted.rs`), review of `c259816`

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

| Path | SHA-256 | Verdict |
|---|---|---|
| `crates/aegisq-core/src/untrusted.rs` | `227fb3883180101b5dedceb1e8b341a7b064ac9663c3575539eadc61b41a7b16` | **changes requested** (A-11) |

## Read, checked, not checked

All three read the whole change and the functions around it. **Nobody read the whole file this time.** R lists what was left out: `Reader`, the rules for commands and SQL, `url_secrets`, `known_tokens`, `byte_lists` and the judges of random text; those lines are the same as at `ace308a`, where a reviewer read the whole file. The line-by-line difference to `51814f5` was not read either, only that to `ace308a`. This has to be made up for, or argued from that review, when the file is approved. Details: [R](reviewers/R.md), [X](reviewers/X.md), [V](reviewers/V.md).

## Answers to the questions

1. **Does anything stay unmasked that was masked? Yes: A-11,** against all four older programs, and B-38.
2. **Can the new end fall before the value ends? Yes,** in the same two findings.
3. **Is needed text masked?** Less than before: the inputs of B-32 in literals keep their algorithm. B-39 is the one exception found. 125,699 lines of real code with `%` or `\` give the same output as at `ace308a` and `540d041`.
4. **Are the places right? Yes.** The new end is always at an ASCII quotation mark. No panic and no failure of `fuzz_redact` in about 650,000 generated inputs of the three.
5. **Time in the square of the length? None found,** in `mask_secrets` to 0.8 MB (lead) and 1.6 MB and more (X).

## A-11: a secret in the literal after an escaped quotation mark is shown

**Medium, new against all four older programs.** `crates/aegisq-core/src/untrusted.rs:840-852` (`around` in `written_spans`), with `plain_literals`. R-1, X-1, each found alone.

| Input (`redact`) | `ace308a`, `540d041`, `a05e150`, `876d2dd` | `c259816` |
|---|---|---|
| `$q = "UPDATE u SET password = \'" . md5("tiger-lily") . "\'";` | `…password = \'[REDACTED]\'";` | `…\'[REDACTED]" . md5("tiger-lily") . "\'";` |
| `sb.append("ALTER USER bob IDENTIFIED BY \'").append("tiger lily").append("\'");` | masked | `tiger lily` shown |
| `cout << "password=\'" << "tiger-lily" << "\'";` | masked | shown |
| `s = "password=\'"; s += "tiger lily"; s += "\'";` | masked | shown |
| `x = "password=\'" + (a ? "tiger lily" : "moon") + "\'"` | masked | shown |

With `%27` in place of `\'` the first row is masked by `ace308a` and `540d041` and shown by `a05e150` and `876d2dd`. R and X saw the secret in the evidence of a finding of a scan too.

**Cause.** The fix of B-32 ends a value that `\'` opens at the `"` of the literal around it. Here that literal ends right after the mark, and the value is in the next one. Two literals joined by `+`, `.` or `&` are bridged by another rule; a call, `<<`, `,`, `+=` and `?:` are not.

**Attempt to refute it.** With a mark of the *same* kind (`"password = \"" . md5("tiger-lily") . "\""`), and in PHP with `'…\'' . md5('tiger-lily')`, every version shows the secret, and those look no less common (a judgement, not a count). The older programs masked the rows above because they read past the end of the literal, more by luck than by rule. RESPONSE.md says that a later literal can now be shown whose text is not known as a secret by itself. But it also says that no case was seen in which a part of the value itself is shown, and here the later literal *is* the value. The rule of the header is the value given to a name that says it is secret, and the form is ordinary code that builds SQL or a command. So it stays on list A.

**Suggested fix (tried in a copy).** Where the end is moved forward and the value has a closing mark of its own later on the line, also mask the plain literals between the new end and the old one. All rows are masked again, also those with a mark of the same kind that all versions show. 92 of the 93 tests of `untrusted` pass. The one that fails is the case `apiKey = "x1y%27"; h = md5(x); g("it%27s")` of `eighteenth.rs`, where `it` in the last literal is masked now; the algorithm stays. The trial also masks `"MD5"` in `MessageDigest.getInstance("MD5")` between the two marks, so literals that name an algorithm should be left out. The trial is no review of a fix.

## List B

- **B-38, low to medium, new (X-2, R, V).** Same place. A stray mark, or a value that is not closed on its line, shows the rest of the value. `curl -d '{\"password\": \"it'\''s tiger lily` shows `'\''s tiger lily`; `'POST /login' body '{\"password\": \"it's tiger lily...` shows `'s tiger lily...`; `5" 'IDENTIFIED BY \'tiger"lilymoon\''` shows `"lilymoon`. The lead adds: a value between `\'` with code in it that has a plain `"`, `$q = "password = \'tiger {$a["k"]} lily\'";`, shows ` lily`, as all versions do between `\"`. In Ruby and C# only the key `k` is shown. The older programs masked all four. Quotation marks that do not pair are a known limit, and the header should name these forms. **Try them again with the fix of A-11**, which touches the same lines.
- **B-40, low, left over from A-9 (V).** `--password%20s.%21lver` and `--password%20s:%40lver` are shown, as at `ace308a`; `540d041` masks them. `ends_format` still takes the `s` before `.` or `:` for the end of a format when an escape follows. It needs a command with its spaces as `%20`, a value that begins with one of a few letters, and an escaped symbol in the third place.
- **B-39, low, new (X-4).** `printf("password: %20s$", digest, name)` now hides `", digest, name)`, as at `540d041`. Only beside a secret name.
