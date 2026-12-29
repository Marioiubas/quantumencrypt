# The author's answer to the AI review of `f087e3f`

> The author is an AI model too. This answer is no review and approves nothing.

The one finding of list A was repeated and is fixed. The fix changes the implementation, so there is a new candidate (the twenty-third, [CANDIDATE.md](../../../CANDIDATE.md)), and the hours of the campaign start at zero again. `untrusted.rs` is unchanged, so the approval of its content still fits.

## List A

| Finding | What was done |
|---|---|
| A-13 | Fixed as suggested, in `scan` of `source/dynamic.rs`: where the end of the argument has no place in the file, because the name of the call was replaced, the parts are looked at up to the end of what was joined. In doubt this says "chosen at run time" once too often: also for an `#if` after the argument in the same statement. That is written down |

## List B

| Finding | What was done |
|---|---|
| B-41 to B-45 | Written down in [SECURITY_ASSUMPTIONS.md](../../../SECURITY_ASSUMPTIONS.md), section 3, as the review advises. `untrusted.rs` is not changed. B-41 hides a call in the evidence only; the finding, its place and its algorithm stay |

Written down there as well, found while testing the fix: of two `using` on one line only the first is read. This is old.

## Statements that said too much

The claim that each such call is "chosen at run time" had no exception for names of `using`, and the author's generator made none, so it could not have shown the finding. "The algorithm is never hidden where `ace308a` shows it" was true of the generated lines only (B-41).

## Checks

- **New in the generator** of `tests/csharp_directives.rs`: the class by its own name, by its full name, by a name of `using` for the class, for `CryptoConfig` and for the namespace; and chains with one end after the `#endif`. 1,600 files pass in both modes. A new test in `tests/call_forms.rs` has six spellings, each with both kinds of end, and checks that a call with two parts, which are all read, gets no such note.
- **A larger run** outside the repository, with 22 spellings of the start of a call (comments, casts, `global::`, a named argument, another call before it) and three seeds of 12,000 files each: 485,196 findings that a combination has, 2 of them missed without a note. Both are of one call that needs more than eight readings, which is written down. Four earlier seeds showed 765 more; in 762 of these the algorithm was reported on its own line and not on the first line of the call, which was a fault of the check, and 3 are the same written limit.
- **Negative control:** without the one line, the same run with one of the seeds misses 1,106 of 163,510, and both changed test files fail.
- **All tests** of the two crates: 969 pass. Clippy has no warning.
- **C# with a known answer:** 13,266 calls, none missed, none reported twice, in both modes.
- **The other generators of C#**, six of the seeds of the last answers: the same counts as at `f087e3f`.
- **Real code:** 895 published Rust packages: 5,716 findings each, no difference. They hold no C#.

The generators are the author's, so this says nothing about forms that they do not make.

## Open

- Whether `source/code.rs`, `source/dynamic.rs` and `source/imports.rs` get a gate is for the owner.
- What the last answers listed as open is still open.
