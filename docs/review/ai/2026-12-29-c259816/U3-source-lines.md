# U3: C# with `#if` (no gate), review of `c259816`

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

No path here has a gate, so there is no verdict and no ledger entry. R and X both ask for a change.

| Path (`crates/aegisq-discovery/src/`) | SHA-256 |
|---|---|
| `source/code.rs` | `01a973225b92a5be80cdb6aac90f5ccb8b2dcf4cffb7e52a97bf0d57ad7296c3` |
| `source/dynamic.rs` (not changed; A-12 is there) | `9042ebd4c88980ff2a545770d723a0ae08294284e2439520e658a74b9d040ef0` |

All three read the C# part of `code.rs` and the use of it in `dynamic.rs`. Details: [R](reviewers/R.md), [X](reviewers/X.md), [V](reviewers/V.md).

## The claims

| Claim | Result |
|---|---|
| A call that a reading finds is chosen at run time wherever the readings lack a combination | **with syntax analysis: holds** in all that was read and generated. **With `--no-syntax`: no** (A-12) |
| No algorithm of a combination is missing without that note, but for the written limits | the same: **no** with `--no-syntax` |
| The note is seldom said of a call that is read in full | **holds**: 2 % of the notes in R's files, about 8 to 9 % in the lead's, which are made of dense `#elif` chains. It is written down that the note can come where all names are reported |
| The count is right for `#if` in `#if`, parts without code, a call that starts or ends in a part | **holds**, by reading (all three) and in the generated files |
| Nothing that the older programs found is lost without anything at its place | **holds** for named algorithms; the note is lost in A-12 |
| Time and memory grow with the size | **holds** for time in about 30 shapes of the three. Memory was not measured |

## A-12: "chosen at run time" is lost where every reading says it

**Medium, new.** `source/dynamic.rs:313` (`Call::merge`, not changed), brought out by the new `lack` in `source/code.rs`. R-2, X-3, each found alone. The lead's generators missed it: they had no `#elif` chain longer than five parts whose parts each close the call.

```csharp
class A { void F(string name) {
var h = HashAlgorithm.Create(
#if S0
"SHA256");
#elif S1
"SHA384");
```

and so on with SHA512, SHA256, SHA384, SHA512, SHA256, **SHA1, MD5**, SHA384, SHA512, then `#endif`.

| Program | `--no-syntax`, at line 2 |
|---|---|
| `ace308a` | chosen at run time, SHA-256, SHA-384, SHA-512 |
| `540d041`, `a05e150` | chosen at run time, SHA-256, SHA-512 |
| `c259816` | SHA-256, SHA-384, SHA-512. **Nothing about SHA-1 and MD5** |

With syntax analysis the small file is right. **But the default mode is hit too:** with 1.9 MB of small classes after it (below the limit of 2 MiB), a scan with syntax analysis loses the note at `c259816` and has it at `ace308a` (lead, R). There the analysis gives up on time.

**Cause.** `merge` lets `Fixed` win over `Unread`. Before, the readings differed, so they were kept apart. Now each says `Unread`, they become one, and that one is merged into the reading of the whole file, which has seen only the first part and says `Fixed`.

**Attempt to refute it.** SECURITY_ASSUMPTIONS.md promises that such a call "is reported as not decided", without an exception for `--no-syntax`. Eight and more parts are not common, but this is the kind of A-10: the reader is told that the call is decided, and MD5 is missing.

**Suggested fix (tried in a copy by R and by the lead).** Let `Unread` win over all but `Later`. The note is back in all inputs. In 1,200 generated files of the lead it is said 2,134 times in place of 2,114, and no name is lost. `call_forms.rs` (42) and `csharp_directives.rs` (1) pass. X found eight parts to be enough. Add chains of eight and more parts, each with its own `);`, to the author's generator, which makes at most three parts and an `#else`.

## Other results

- **Every combination, lead:** 10,300 generated files, about 195,000 combinations, both modes. In the last 6,600 of these files 161 names are missing without a note, beside 32,992 that are told (`540d041`: 1,796). A program compared each of them with the lines that are reported: none is at a line where anything of the call is reported. So all are calls whose name and bracket no reading joins, which is written down.
- **R and X:** about 21,000 and 20,500 files. With syntax analysis, nothing beyond the written limits.
