# V: lead (review of `ace308a`)

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

"New" is `ace308a`, "old" is `540d041`. Secrets are made up, or the examples of Amazon's documentation. The code was read before RESPONSE.md.

## Pin

- `cargo xtask candidate`: 219 files match, digest `a4160f76…548a`. `sha256sum -c docs/review/packages/dev2x-ace308a.sha256`: 59 of 59 OK.
- That list differs from the one of `540d041` in one line, `untrusted.rs`.
- `crates/`, `vendor/`, `Cargo.toml` and `Cargo.lock` are the same at `ace308a` and `feb4353`.
- Old and new were built with `--release` in their own checkouts and target directories. SHA-256: old `5adef807…ce0d6e` (the one that the last review recorded), new `a4224d67…6442b3`. The small programs that call the library were built for new, old, `a05e150` and `876d2dd`; all four differ.

## Read

The whole difference of `crates/` to old. `untrusted.rs`: the header, 222 to 262, 625 to 1230, 5582 to 5625, 5844 to 5900. `code.rs`: `branches`, `pair`, `choices` and what they call. `fuzz.rs`: `unredacted`, `fuzz_redact`. The lead did not read `untrusted.rs` as a whole; R did.

By reading: a decoded quotation mark is now two characters, and `whole` gives all of an escape for a place inside it, so both ends stay boundaries. All readings that `540d041` had are among the first five of the new ones, so nothing that one of those readings found can be lost by the choice of readings. A note "chosen at run time" can be, and is: A-10.

## Run

| Check | Result |
|---|---|
| The inputs of A-6, A-7, B-23, B-24, B-25, B-26, B-27, B-28, B-29, B-30, B-31, and about 25 other spellings, in the versions | see the table in the summary |
| 184,452 different lines with `%` or `\` of Python, C headers, Rust crates and others (corpus sources left out) | 2 differ, both B-32; none shows more |
| 120,000 generated lines (names, secrets, both quotation marks, seven spellings of an escape), four versions | nothing shown that `a05e150` or `876d2dd` masked; 122 where old masked more, and the ones looked at have quotation marks that do not pair. In 1,853 lines the word `md5` is newly hidden, in 551 newly shown (B-32) |
| 15 repeated patterns, 100 KB and 400 KB | in proportion, at most 2 times old |
| The author's comparison with every combination, with other seeds and four more forms of a call (two calls, `using`, a block after the call, `TripleDES`), 6,000 files, 25,693 combinations | none of 63,589 missed. As the author's, it has no two `#if` beside each other in one call |
| 72 calls with two `#if` of three to five parts, both modes | A-10 |
| Six patterns of directives, 20 KB to 780 KB | in proportion. **R found one that is not** (A-8), repeated |

## Findings

**B-32** was found by the lead, and by R and X, each alone. **A-8** (R), **A-9** (R, X) and **A-10** (X) were missed by the lead and then repeated by it. The lead's generator for lines had no secret that begins with one of the five letters and a symbol, and its patterns for time had no long row of empty `#elif`.

A first suspicion was dropped: `safe_identifier` shows what follows a key ID after `/`, `-`, `_`, `+` or `:` (`CN=AKIAIOSFODNN7EXAMPLE/wJalr…`). `a05e150` and `876d2dd` showed the same and, but for `:`, the key ID too, so nothing got worse.

## Trial of the fixes

The suggested fixes of A-8, A-9, A-10 and B-32 were put together into a copy, outside the repository. All inputs of these findings are then right, and the 91 tests of `untrusted` pass. Of `call_forms.rs` 39 pass and one fails: `two_groups_of_directives_in_a_call_of_csharp_are_read_together` expects no "chosen at run time" for a call with nine combinations, eight of them read, where all names are reported, and the fix of A-10 adds the note there. `csharp_directives.rs` passes. The price of the fix of B-32: in 60,000 generated lines 53 show more than new does, those looked at with quotation marks that do not pair. This trial is no review of a fix.
