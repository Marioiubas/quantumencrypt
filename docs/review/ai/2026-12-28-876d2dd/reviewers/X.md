# X: adversary (review of `876d2dd`)

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

The lead wrote this file down from X's report, shortened. X had the code and the questions, and neither RESPONSE.md nor the results of the others. "Lead" says what the lead repeated with a program or harness of its own. In inputs, `⏎` is a line end; C# inputs stand in `class A { void F() { … } }`.

## What X ran

- **Masking:** 654,975 generated texts through `fuzz_redact`, and `mask_secrets` old against new (seeds 101, 201, 202, 203).
- **C#:** 259,835 generated files, each in one mode: plain 90,463 (seeds 11, 12, 13, 21), with multi-line strings and comments 44,961 (14, 23), with directives in strings 20,337 (16), hostile 104,074 (15, 22).
- **Time:** 25 shapes at 100, 200 and 400 KB in both modes. **Memory:** 10 shapes at 1 and 2 MB, `--no-syntax` only.

## Findings, with X's severity

| Id | Severity | What | Lead |
|---|---|---|---|
| H1 | high | a secret in the evidence, where its name stands before `#if` and the first part ends the statement | **repeated**; part a older, part b new in the default mode. The lead says medium |
| H2 | medium, stops the campaign | `fuzz_redact` fails on short texts with `%` escapes | **repeated**: four inputs, all 256 first bytes, old and new |
| H3 | medium | a runtime selection is lost | **repeated**, found by the lead too |
| H4 | medium | an `#if` without `#else` is never read as left out | **repeated**; older. The lead says low |
| H5 | low | 30 lines of comment in a left-out part hide the call, 29 do not | **repeated** |
| H6 | low | one call gives `RSA` and `RSA-2048` in the default mode | **repeated**, found by the lead too |
| H7 | low | new false finding: a directive in a verbatim string turns the string after it into code | **repeated** |
| H8 | low | the budget of `dynamic.rs` runs out sooner: three literals are called runtime choices (8,003 for 8,000) | **repeated** |
| H8, second part | low | a file of 3,200 calls through aliases becomes "incomplete" | **not repeated**: two files of the lead gave the same answer in old and new |
| H9 | info | only new masks `path\u002f202109211551`, and a timestamp after `%2F` with the host before it | **repeated** |

The inputs are in [U1](../U1-material.md) and [U3](../U3-source-lines.md).

X asks for H1 and H2 to be fixed before the campaign, and recommends H3.

## Tried without a hit

No masked output with sixteen hexadecimal digits in a row; no text that new shows and old masks; no panic; no algorithm finding of old lost; no exact duplicate (same line and name); time linear for all shapes; memory at most 1.75 times old; CRLF, BOM, raw, verbatim and interpolated strings.

## Not tried

Notebooks, archives, the parser process under attack, `experimental-helpers`, the AI rules, U+2028 and U+0085 as line ends, memory with syntax analysis or above 2 MB, coverage-guided fuzzing, growth of masking time on long lines.
