# U1: the masking rules (`untrusted.rs`), review of `ace308a`

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

| Path | SHA-256 | Verdict |
|---|---|---|
| `crates/aegisq-core/src/untrusted.rs` | `b9ca6410bbed435cfe944b81ffbf717ba17057c8a12f41d1d62f4d3977a4c7e2` | **changes requested** (A-9) |

## Read, checked, not checked

R read the whole file (6,656 lines), X and the lead the change and what it touches. Details: [R](reviewers/R.md), [X](reviewers/X.md), [V](reviewers/V.md). Not checked: libFuzzer by the reviewers, other systems than Linux.

## Answers to the questions

1. **Does anything stay unmasked that was masked? Yes: A-9,** against `540d041`. Against `a05e150` and `876d2dd` nothing was found. Besides A-9: the end of a value after an escaped quotation mark in a text whose spaces are escaped too (B-34), and texts whose quotation marks do not pair.
2. **Is needed text masked?** Digests, commit ids, versions, places and formats stay in what was tried. **The rest of a line after a literal can be hidden, with the algorithm** (B-32), and the `.json` of `AKIA….json` (B-35).
3. **Are the places right? Yes.** No panic in about 900,000 texts of R and X; no failure of `fuzz_redact` in about 510,000 runs.
4. **Can a value beside an escape or a quotation mark be shown?** Yes: A-9, B-34, and B-28 as written down.
5. **Time in the square of the length? None found,** to 1 MB.

## A-9: a secret after `%20` is shown if it begins with s, d, x, X or u and a symbol

**Medium, new against `540d041`.** `crates/aegisq-core/src/untrusted.rs:734-737` (`character`). R-A1, X-A1.

| Input (`redact`) | `540d041` | `ace308a` |
|---|---|---|
| `--password%20s!lver-moon` | `--password%20[REDACTED]` | shown |
| `docker%20login%20--password%20d@tigerlily` | masked | shown |
| `"cmd=login%20--token%20x$ilver-moon"` | masked | shown |
| `--password%20söme-pass9` | masked | shown |
| `ENV%20DB_PASSWORD%20s!lver-moon` | masked | shown |

**Cause.** The fix of B-25 takes `%20s` for a format where no *run character* follows. A symbol or a letter that is not ASCII is none, so `%20s!lver` is a format, the space is not read, and the option has no value.

**Attempt to refute it.** `a05e150` and `876d2dd` show these too, and a whole command with `%20` is not common. But `540d041` masks them, the header promises `--password x`, reads escapes, and does not name this as a limit. About 5 of 62 letters and digits begin such a word, and a symbol in second place is ordinary in a password.

**Suggested fix (tried in a copy).** Say what may follow a format, not what may not: after any dots, the end, white space, or one of `"`, `'`, `` ` ``, `,`, `;`, `:`, `)`, `]`, `}`, `|`. All rows are masked again and the inputs of B-25 stay as they are. Add the rows as tests.

## List B

- **B-32, low to medium, new (V, R-B1, X-A2).** `untrusted.rs:688` (`Decoded::of`) with `:820` (`written_spans`). The other half of B-23: an escaped quotation mark of the *other* kind in a masked literal hides the rest of the line.

  | Input | `540d041`, `a05e150` | `ace308a` |
  |---|---|---|
  | `c = AES.new(b"\x18\x27\xa6…", AES.MODE_ECB)` | `c = AES.new(b"[REDACTED]", AES.MODE_ECB)` | `c = AES.new(b"[REDACTED]` |
  | `{"password":"O\u0027Brien9x","alg":"RS256"}` | `…"[REDACTED]","alg":"RS256"}` | `{"password":"[REDACTED]` |
  | `key = "\xa0\x27\x9f"; c = DES.new(key, DES.MODE_ECB)` | the call stays | the call is hidden |

  A raw `\'` between `"` did this in all versions. The finding, its place and its algorithm stay right in the report (repeated with `scan`), only the evidence is cut. A random key of 16 bytes written as `\x..` has a `27` in about 6 % of cases. **Cause:** `escaped_quotes` takes away the plain marks, the `'` opens a literal that never ends, and the cap at line 820 looks for a plain mark of the same kind only. **Fix (tried in a copy):** also end the span where the plain literal ends that it starts in, whatever its kind.
- **B-34, low, new against `540d041` (R-B3, X-B1).** `curl%20-u%20bob%3Atiger%27lily%20…` shows `%27lily`. The header says so for `tiger\'lily`; it should name the escaped forms.
- **B-35, low (X-B2).** `AKIAIOSFODNN7EXAMPLE.json:12` loses `.json`, as before `540d041`. It follows from the fix of A-7.
