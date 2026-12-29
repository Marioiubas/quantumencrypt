# U3: C# with `#if` (no gate), review of `f087e3f`

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

No path here has a gate, so there is no verdict and no ledger entry. V asks for a change, and the lead agrees.

| Path (`crates/aegisq-discovery/src/`) | SHA-256 |
|---|---|
| `source/dynamic.rs` | `36059811af6a2f825e5fb1fd32f747882794fd98a4318007e17bd1cb4edf2576` |
| `source/code.rs` | `01a973225b92a5be80cdb6aac90f5ccb8b2dcf4cffb7e52a97bf0d57ad7296c3` |
| `source/imports.rs` | `4dcb50cad4f97ed119df942acbb7f64d23c2228f57dc6df1712da491804c4bf9` |

`imports.rs` and `code.rs` did not change; A-13 runs through the first.

## The claims

| Claim | Result |
|---|---|
| A call that a reading finds is chosen at run time wherever the readings lack a combination | **holds for a call by its own name**, with syntax analysis, with `--no-syntax` and where syntax analysis gives up. **Does not hold through a `using` alias** (A-13) |
| No algorithm of a combination is missing without that note, but for the written limits | the same: **no** for A-13 |
| The note is not said of calls that are read in full, in any language, because of the new order | **holds.** By reading, `Unread` is only made for files of C# with directives. 6,887 real files (lead) and 3,200 generated ones in eight languages (V) give the same notes as before |
| Nothing that an older program found is lost without anything at its place | **holds** in all files compared |

Generated files with every combination written out: about 2,700 cases by R and 8,700 files by V. None is missed beyond A-13 and the written limits. As a control, R's check finds the old fault in `c259816`.

## A-13: a call through an alias is never "chosen at run time"

**Medium, not new** (the same at `c259816` and `ace308a`). `source/dynamic.rs:560`, with `Qualified::origin` in `source/imports.rs:199`. Found by V; R's generator had no alias.

```csharp
using HA = System.Security.Cryptography.HashAlgorithm;
class A { void F(string name) {
var h = HA.Create(
#if S0
"SHA256");
#elif S1
"SHA384");
```

and so on with SHA512, SHA256, SHA384, SHA512, SHA256, **MD5**, SHA384, SHA512, SHA256, then `#endif`.

| Written as | Output for line 3, both modes |
|---|---|
| `HA.Create(` | SHA-256, SHA-384, SHA-512. **Nothing about MD5, "0 need action", "Coverage: complete for the declared scope"** |
| `HashAlgorithm.Create(` | chosen at run time, SHA-256, SHA-384, SHA-512 |

The same for an alias of `CryptoConfig`, for a `global using`, and where one `);` follows the `#endif`. In the lead's files it starts at eight parts, in V's at nine. An alias of the namespace is right.

**Cause.** `skips_in` is asked only if the end of the argument has a place in the file. For a call whose name was qualified, `q.origin(c.end)` gives a place only for a byte in the inserted qualifier. The end of the argument is never there, so the question is not asked and the call stays `Fixed`.

**Attempt to refute it.** Aliases of this class with eight and more parts are rare, the fault is old, and a sentence in a document could name it. But SECURITY_ASSUMPTIONS.md promises the note without an exception. More important, the report itself says "complete" and "0 need action" while a build of the file uses MD5. By that measure A-10 and A-12 were on list A, and this is the same fault in a third way in. It is not a matter of coverage, because the call is found and is said to be decided.

**Suggested fix (tried in a copy).** Where the end has no place, take the end of the joined text: `q.origin(c.end).or(j.text.len().checked_sub(1))`. The note is there in every form above, in both modes, and none is added to the calls with two, four and seven parts. In V's 1,200 generated files with aliases it is said at 561 places in place of 556 (`--no-syntax`: 578 in place of 574), and no finding is lost. `call_forms.rs` (43), `csharp_directives.rs` (1) and the tests of `untrusted` (94, with the trial of B-41) pass. Add an alias to the calls of `tests/csharp_directives.rs`, also with the long chains.

The trial is no review of a fix.
