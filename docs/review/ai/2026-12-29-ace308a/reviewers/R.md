# R: reviewer (review of `ace308a`)

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

R had the code and the questions, not RESPONSE.md and no result of the others. The text below is R's own. "New" is `ace308a`, "old" is `540d041`; `S` is a temporary folder that is not kept.

**In the summary** R's A1 is A-9, A2 is A-8, B1 is B-32, B2 is B-33 and B3 is B-34. **Repeated by the lead:** the inputs of A1, A2 and B2, and the fault of B1 with inputs of the lead's own. Not repeated: the counts and the two tried fixes.

## Review R: ace308acb415 against 540d041

**Verdict: not yet approved. There are two list-A findings. Each has a small fix that I tried in a copy; it worked there. Approve `untrusted.rs` once A1 is fixed.** I found no panic, no failure of the fuzz property, and no lost named C# finding.

All secrets below are made up.

## What I read
- `crates/aegisq-core/src/untrusted.rs` lines 1–6656, its full diff against 540d041, and `untrusted/tests/seventeenth.rs`.
- `source/code.rs` 1–700, `source/dynamic.rs` 400–640, `source.rs` 1560–1960, the `source/lexical.rs` diff, `fuzz.rs` 34–94 and 463–494.
- The C# limits in `docs/SECURITY_ASSUMPTIONS.md`.

## List A: needs a code change before the campaign

### A1, medium: a secret after `%20` is shown when it starts with s, d, x, X or u and then a symbol or a non-ASCII letter
**Where:** `untrusted.rs`, `character`, the format arm (~l. 730).

`%20s!` is taken for a printf format, so the space is not decoded and the option or name before it is not seen. 540d041 masked these. a05e150 and 876d2dd showed them. The file header promises `--password x`, and does not list this as a limit.

| Input | new | old (540d041) |
|---|---|---|
| `--password%20s!lver-moon` | unchanged, shown | `--password%20[REDACTED]` |
| `mysqldump%20--password%20s!lver-moon%20db` | shown | `…%20[REDACTED]%20db` |
| `"cmd=login%20--token%20x$ilver-moon"` | shown | `…%20[REDACTED]"` |
| `--password%20söme-pass9` | shown | `--password%20[REDACTED]` |
| `ENV%20DB_PASSWORD%20s!lver-moon` | shown | `…%20[REDACTED]` |

With `:` or `=` before the `%20`, the value is still masked, but the `%20` is swallowed too.

**Fix that I tried:** treat `%20[sdxXu]` as a format only if what follows is the end of the text, white space, or one of `` " ' ` \ , ; : ) ] } | . ``. Add this to the guard:
```rust
&& !(b[at + 1..].starts_with(b"20")
     && rest.first().is_some_and(|c| !c.is_ascii_whitespace() && !b"\\\"'`,;:)]}|.".contains(c)))
```
- All five rows are masked again.
- `key=%20s"`, `%20s|%20s` and `%20s\n` stay.
- `printf("key=%20s!", md5(x))` also stays.
- The 91 core unit tests matching `untrusted` pass.
- Output on 5345 real lines with escapes is identical.

### A2, medium: time is quadratic in a chain of `#elif`
**Where:** `source/code.rs`, `pair`, `if choice.is_some() || !has.contains(&None)`.

When an `#if` has an `#else`, `has` starts empty. With N `#elif` that have code followed by N that are empty, each empty one searches past N entries.

**Input:** `"#if A\nx\n" + "#elif\nx\n"*N + "#elif\n"*N + "#else\n#endif\n"`

| Size | new, syntax on / off | old | with fix |
|---|---|---|---|
| 1 MiB | 4.5 s / 4.0 s | 0.6 / 0.2 s | 0.8 / 0.3 s |
| 2 MiB | 30.1 s / 28.3 s | 1.5 / 0.7 s | 1.7 / 0.8 s |

A 2.88 MB file came back at once with nothing in both versions, so I take a file-size limit to bound the cost per file. Many such files still add up. It contradicts the claim that time is linear in file size.

**Fix that I tried:** keep one flag per `#if`.
```rust
let mut empty: Vec<bool> = ifs.iter().map(|i| !i.closed).collect();
…
if choice.is_some() || !std::mem::replace(&mut empty[*of], true) { has.push(choice); }
```
The totals of missed, silent and extra results were the same as before on 6000 generated cases.

## List B: can be written as a limit

### B1, low, over-masking and a regression: an escaped quotation mark of the other kind in a masked literal hides the rest of the line
**Where:** `Decoded::of`, which writes `\'` for `%27`, `\x27` and `\u0027`.

| Input | new | old and a05e150 |
|---|---|---|
| `password = "it%27s-tiger"; h = md5(x)` | `password = "[REDACTED]` | `password = "[REDACTED]"; h = md5(x)` |
| `cfg = {"password": "it%27s-tiger", "alg": "RS256"}` | `…"[REDACTED]` | `…"[REDACTED]", "alg": "RS256"}` |
| `let seed = b"\xa0\x18\x27\xa6…"; let h = Md5::digest(seed);` | `b"[REDACTED]` | keeps `Md5::digest(seed)` |

- The seed form also occurs in real crate sources. By arithmetic, a random 16-byte seed has a `\x27` in about 6 % of cases.
- Nothing leaks, but the algorithm can vanish from the shown line.
- A literal `\'` between `"` already did this in all versions I compared.
- Suggested fix: read an escaped mark as closing nothing when the literal is delimited by the other kind. I did not try this. Otherwise add it to the header.

### B2, low: a call can be named by one part while another part is dropped silently
```
x = HashAlgorithm
#if A
.Create(
#endif
#if B
#else
#if C
#if D
"SHA1"
#else
"MD5"
#endif
#endif
#endif
);
```
With syntax on, new gives only MD5. 540d041 gives MD5 and "chosen at run time". a05e150 gives only MD5.

- The SHA1 part is read, but only while `.Create(` is left out, so no reading counts as missing.
- In 12 000 generated results, new was silent in 111, 540d041 in 1893, a05e150 in 2412 and 876d2dd in 3962. In 57 of them new was silent where 540d041 was not.
- The existing limit ("only certain parts … make") roughly covers it. Its next sentence, "reported as not decided where a part that no reading takes has some of it", should add that a part read only without the rest of the call is not reported.

### B3, info: an escaped quotation mark in an unquoted value ends the masking
`curl%20-u%20bob:tiger%27lily%20http://h.example` gives `bob:[REDACTED]%27lily`. 540d041 masked all of it. The header states this for `\'`; add `%27`, `\x27` and `\u0027`.

## Checked, with results
- **Masking, generated:** 300 000 generated lines (27 forms, 5 kinds of escape, both quotation kinds, non-ASCII neighbours).
  - Of the first 100 000, none was masked at a05e150 or 876d2dd and shown now, by my test for a visible secret; about 31 000 went the other way.
  - Differences against 540d041 were 656 in 100 000, and 595 in 200 000 without the randomly escaped lines. I looked at the most frequent groups, not at each one. They were A1, B3, option names that 540d041 masked needlessly, and partly escaped lines that I did not trace one by one.
- **Real text:** 5345 lines with escapes from crate sources. Two differ from 540d041 (both B1); three differ from a05e150 (those two, and a percent-encoded alphabet now masked).
- **Text that must stay:** in the samples I tried, `%02x`, `%64x`, `LIKE '%25abc%'`, places in a file and Windows paths stay.
- **Char boundaries and panics:** 400 000 token-soup lines in all three modes, no crash.
- **`fuzz_redact`:** about 103 000 runs from the repository's seeds and mine, no failure, slowest 95 ms. `fuzz_ast_csharp`: 19 000 runs, none failed, slowest 131 ms. This was a simple mutator without coverage guidance.
- **Mask time:** 18 patterns at 0.5 and 1 MB grow about linearly; new is at most about twice old.
- **C# against older versions:** 30 000 generated results. No named algorithm of 540d041, a05e150 or 876d2dd was lost without something at its line. Where only a "run time" note vanished and left nothing, the samples I looked at were calls whose parts hold no code, which fits the stated rule.
- **C# against full expansion:** 18 000 results, 2 extra findings. I looked at one, a deep nest with `--no-syntax`.
- **Directives:** stray `#endif`/`#else`/`#elif`, a BOM, CRLF and `#  if` behave as in old. Names in comments and strings gave no finding that old did not give.
- **C# time and memory:** 100 000 nested `#if` 1.5 s for both modes, 80 000 sequential 1.7 s, 160 000 `#elif` 2.0 s, 160 000 unclosed 1.4 s. Memory was at most 304 MB and close to old. A 170 s random search over directive patterns found no other quadratic shape.

## Not checked
- The changed tests `call_forms.rs` and `csharp_directives.rs`; the `51814f5` diff as a separate text.
- `ast_*` targets other than C#; the full workspace test suite with the two fixes.
- Whether the command-line report marks a file over the size limit as incomplete (old and new gave the same harness output).

I changed nothing in the checkouts. The scripts are in `S/R`; the copy with both fixes is `S/R/fix`.
