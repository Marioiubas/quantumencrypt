# R: reviewer (review of `876d2dd`)

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

The lead wrote this file down from R's report, shortened. R had the code and the questions, and neither RESPONSE.md nor the results of the others. "Lead" says what the lead repeated.

**R's verdict:** `untrusted.rs`: changes requested; the new line is right and unmasks nothing, but the check of the campaign still fails on `%2f` and `%3d`. C# with `#if`: changes requested for one regression (R-B), otherwise sound.

## Read

The whole difference; `untrusted.rs` 250-396, 500-870, 5380-5790, 6178-6425; `code.rs` 1-290; `source.rs` 1190-1985; `dynamic.rs` 1-640; `lexical.rs` 20-420, 592-650; parts of `imports.rs`; `fuzz.rs` 1-136, 465-583; `signs_in_time.rs` by its difference.

## Ran

Release builds of old and new with debug assertions and overflow checks.

- `fuzz_redact` on generated texts, new: 4 runs of 60,000. Three without `%`: no failure; one with `%`: 21. Old on the same texts: 142 with `%`, 50 without.
- Masking time, 420 units at 20, 80 and 320 KB: five grew 4.6 to 9.8 times for four times the length, at most 139 ms at 320 KB; the others linear.
- C# fragments at random, 2 × 40,000, both modes: no finding lost, no panic, no change in warnings or fallbacks.
- 8,000 programs with `#if` only at the top: new equals old. 7,000 with directives in calls: a constant is not followed there.
- 972 directive units and 24 shapes of files up to 800 KB: linear; time at most 1.4 times old, memory within 3%.
- `call_forms` (31) and `signs_in_time` (2) passed.

## Findings, with R's severity

| Id | Severity | What | Lead |
|---|---|---|---|
| R-A | high for the campaign, medium as a leak; older | a value next to `%2f` or `%3d` is shown, and `fuzz_redact` fails; `fuzz_scan_file` too | **repeated** for `fuzz_redact`; `fuzz_scan_file` not repeated |
| R-B | medium, new | runtime selections are lost, also with an empty `#else` and with a weak name in `#elif` | **repeated** |
| R-C | low, new with syntax | `RSA` and `RSA-1024` for one call | **repeated** |
| R-D | low, new in the default mode | the value of the second part of a split assignment is shown | **repeated** |
| R-E | low | over-masking after an escape: account numbers, times, short container ids | **repeated** for two of the four |
| R-F | low, older | an `#if` without `#else` is always read as taken | **repeated** |

R asks for R-A and R-B before the campaign. R would accept R-D as a written limit.

**The time test:** slightly weaker, acceptable (see [U3](../U3-source-lines.md)).

## Not checked

The targets under libFuzzer, the full test suite, `experimental-helpers`, formats other than JSON, languages other than C# beyond `signs_in_time`, files over the size limit.
