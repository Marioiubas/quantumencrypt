# U1: the masking rules (`untrusted.rs`), review of `f087e3f`

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

| Path | SHA-256 | Verdict |
|---|---|---|
| `crates/aegisq-core/src/untrusted.rs` | `9dccd3d2e7623e690424e5fe9cee7096218faa50b8313eba72fe955e7de254d2` | **approved**, with open low findings |

## Read, checked, not checked

- **R read the whole file,** lines 1 to 6685 in order. The last review had asked for this. V and the lead read the changed functions and those around them, not the whole file.
- **Run:** about 895,000 generated texts by the three (R 240,000, V 455,000, lead 200,000), compared with `c259816` and `ace308a`, the lead's also with `540d041`, `a05e150` and `876d2dd`. The checks of the fuzz target ran on about 247,000 texts, without a failure and without a panic.
- **Real lines:** 300,000 (R) and 43,634 with escapes or formats (lead): the same output as `ace308a`.
- **Not checked:** libFuzzer with coverage, memory, platforms other than Linux x86-64. Of the lines that `540d041` masks and this one shows, only a sample was looked at.

Details: [R](reviewers/R.md), [V](reviewers/V.md), [L](reviewers/L.md).

## Answers to the questions

1. **Does anything stay unmasked that was masked?** Only in rare forms: B-43, and against `540d041` also the written limit of a mark of the same kind and B-42.
2. **Can a part of a secret be shown after a format or an escaped sign?** Yes, in the made-up forms of B-42 and B-44, none of them new.
3. **Is needed text masked?** After an escaped mark of the other kind the rest of the line is (B-32, written down). New is B-41. Commit ids of 40 digits and `sha256:` digests are masked by plain `redact`, as in both older programs. Versions, paths, addresses and most formats stay.
4. **Are the places right?** Yes, by reading (R, lead) and in all runs.
5. **Time in the square of the length?** None found in about 120 patterns of the three.
6. **Do the limits say what the code does?** Yes for the sentences on escapes and formats that were tried, two of them loosely (B-45).

## List A

None in this file.

## List B

| Finding | Severity | Age | Input | What happens |
|---|---|---|---|---|
| B-41 (V) | low | **new** against `c259816` and `ace308a`; `540d041` does the same | `printf("key: %64x\|%3d", MD5(x), t);` | `"[REDACTED]` after the format: the call is hidden in the evidence. The finding, its place and its algorithm stay. `%3d` is read as an escaped `=` (`untrusted.rs:769-772`). With `\n` after it, or `%5d`, the line stays |
| B-42 (V, R, lead) | low | old; `540d041` masks them | `--password%20s.%21s!lver-moon`, `--password%20s.%27lver-moon`, `--password%20s.\nlver-moon` | shown: what follows the sign looks like a second format, a mark or a line end. What is left of B-40 |
| B-43 (R) | low | **new**, the first against both, the second against `ace308a` | `password%20%20s.%21shunter2lily`, `password%20%20s$hunter2lily` | shown. Two blanks after a plain word. Written with real blanks, every program shows it; after `--password` it is masked |
| B-44 (R) | low | old | `--password%20%2BtigerLily9x` | shown, because the escaped `+` is taken for the start of a path. With a plain `+` it is masked |
| B-45 (R) | info | old | `password %3D tigerlily9`, `password\u{3d}tigerlily9`, "a sign like `$`" | the first two are shown, and the head of the file does not name them. The third is true of `$` and `@` only |

**Attempt to refute the approval.** B-43 shows text that the last program masked, so one can ask why A-11 blocked the file and B-43 does not. A-11 was ordinary code that builds SQL. B-43 needs two escaped blanks after a plain word and a value that begins with a letter of a format. The older programs masked it only because they took `%20s` for a format. The plain text is not known as a secret by any program.

**Advice.** Leave this file as it is, so that the approval holds. A fix of B-41 (count `%`, a digit from 1 to 9 and `d` as a format if no letter or digit follows) was tried in a copy; it would need a new review of the file. B-41 to B-45 can be written in SECURITY_ASSUMPTIONS.md, which is not frozen.
