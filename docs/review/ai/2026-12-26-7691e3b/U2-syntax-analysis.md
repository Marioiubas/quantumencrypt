# U2: source code, imports and the clock (ungated code)

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `7691e3bca1432dcc9927b1383cd8ef44b5518165d9bbf3425926f5df711ed456`, compared with `328392d`. Inputs, lines and fixes for every finding are in the reports of the reviewers: [SA](reviewers/SA.md), [XA](reviewers/XA.md), [XR](reviewers/XR.md), [V](reviewers/V.md).

The gated files of this unit, `ast/*`, are unchanged and were approved earlier. They were not read again. This report is about the changed code without a gate: `discovery/src/lib.rs`, `source.rs`, `source/lexical.rs`, `source/imports.rs`, `source/dynamic.rs`, and `core/src/clock.rs`.

## The clock

It leaves no wrong state behind. SA ended it at 230 different steps and XR injected ends in 131,208 scans: each time exactly one file or member was given up and counted, and the findings of the others did not change. It has two limits:

- **It does not look into every reader.** Nothing in `discovery/src/kms/` calls `tick()`, so the bound that the author names for U45A-5 is not there (V-1, in [U4](U4-terraform-kms.md)).
- **It is for one file or member, not for a total** (XR-1, in [U3](U3-archives-images.md)).

Nobody ran a real member for 120 seconds.

## Findings of this unit

### XA-1, medium, older: in a file with CRLF, a Python import that goes on after a backslash is lost
`source/imports.rs`, `Reader::skip`. `from hashlib import sha256, \` CR LF `    md5` and then `md5(y)`: no finding, "complete", exit 0. With LF alone MD5 is reported. Repeated by the lead. This is ordinary code in an ordinary Windows checkout.
**Fix:** accept `\` CR LF as well. List A.

### XA-2, medium, older: a `#` comment in a wrapped PHP call hides the call
`source/lexical.rs`. `openssl_sign(` over several lines with `# sig :(` beside an argument: no finding, "complete". Repeated by the lead. **Fix:** one function that says what starts a comment in each language, used in every place. **XA-5** (low to medium) is in the same function: `//` inside `/* */` cuts the line. List A.

### SA-2, low, new: a Python alias in two forms of Unicode
`from hashlib import md5 as café` used with the accent as a separate character: no finding and "complete"; the version before said "incomplete". Repeated by the lead. Rest of U2A-3. **Fix:** normalise, or count the file. Small; best done in the same change.

### LEAD-1, low: two time tests fail in the hosted CI run
See [SUMMARY.md](SUMMARY.md). The limit of 2 seconds is in `ast/csharp.rs:668` and `ast/rust.rs:679`.

SA-3, SA-5, XA-8: list B.

## Not checked

Kotlin, Scala and Ruby by example only in small number. `--no-syntax` was compared for a part of the cases.
