# V: lead (review of `c259816`)

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

"New" is `c259816`, "old" is `ace308a`. Secrets are made up. The code was read, and the first inputs were written, before RESPONSE.md. The summary of the last review was read before the own tests of the old findings.

## Pin

- `cargo xtask candidate`: 220 files match, digest `c1f8287b…1a45`. `sha256sum -c docs/review/packages/dev2x-c259816.sha256`: 59 of 59 OK.
- That list differs from the one of `ace308a` in one line, `untrusted.rs`.
- `crates/`, `vendor/`, `Cargo.toml`, `Cargo.lock` and `.cargo` are the same at `c259816` and `2197d9d`.
- A small program that calls the library was built with `--release` for five versions, each from its own export of the commit and target directory. All five hashes differ: new `751f8fc8…ee26`, old `5bd0d82e…4e1f`, `540d041` `4841e7e8…d69f`, `a05e150` `514a844b…fccd`, `876d2dd` `1b50746f…57a4`. The command-line program itself was not built.

## Read

The whole difference of `crates/` to old. `untrusted.rs`: the header, 1 to 330, 590 to 1010, `escaped_quotes`, `plain_quotes`, `plain_literals`. `code.rs`: all but the PHP part in detail. `dynamic.rs`: 270 to 345, 455 to 620. `source.rs`: `scan_source_full`. `fuzz.rs`: `fuzz_redact`.

By reading, the count of `Combinations::of` is right: the texts of a branch are the product of those of the `#if`s in it, the empty one is counted once, the cap is kept, and two different choices have different sets of parts with code. **The lead read `merge` and did not see A-12 in it.**

## Run

| Check | Result |
|---|---|
| The inputs of A-8, A-9, A-10 and B-32 to B-35 with other spellings, new and old. For B-36 and B-37 only one small input each of the lead's own, new only | see the table in the summary |
| 125,699 different lines with `%` or `\` of Rust crates, Python and other installed code (corpus sources left out) | new, old and `540d041` give the same output; `a05e150` differs in 28 lines, in the ones looked at it masks less |
| 600,000 generated lines with escaped marks, new against old | nothing shown that old masked; the algorithm comes back in about 6,000 cases. Against `540d041` about 6,700 of each 200,000 show more: in those looked at, values without quotation marks (B-34) and marks of mixed spelling |
| 600,000 more, also with `""`, `'\''` and two backslashes before a mark | 263 show more than old; those looked at have a plain mark in the value (B-38) |
| 39 hand-made lines of shell, SQL, PHP, Ruby, C#, Python, HTML | five differ from old: one better, four B-38 |
| `fuzz_redact`, 450,000 generated inputs | no failure, no panic |
| `mask_secrets`, 19 repeated patterns, 200 KB and 800 KB | in proportion |
| C#: 10,300 files with every combination | see [U3](../U3-source-lines.md) |
| C#: nine shapes, two sizes (four times), and that of A-8 | in proportion, about as old |
| 93 tests of `untrusted` | pass |

## Findings

**A-11** and **A-12** were missed by the lead, found by R and by X, and repeated by the lead on all five programs. The lead's lines had each secret inside one literal, and its `#elif` chains were too short. The PHP form in B-38 is the lead's, and so is B-40.

## Trial of the fixes

Both fixes were put into a copy outside the repository. The results are in [U1](../U1-material.md) and [U3](../U3-source-lines.md). One test of `untrusted` then fails, and why is said there. This trial is no review of a fix.
