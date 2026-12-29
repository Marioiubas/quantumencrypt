# V, lead: report on `a05e150`

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

"Old" is `876d2dd`, "older" is `c2c2a5e`, "new" is `a05e150`. Each was built in its own checkout. The lead read the code before the author's answer.

## The pin

- `sha256sum -c docs/review/packages/dev2x-a05e150.sha256`: 59 of 59 match.
- `cargo xtask candidate`: 217 files match, digest `eb28b26e06bf7ecf135edc984a3604f33cb17c7e72621b59b884aa0ad8693d15`.
- The packages of the two candidates differ in two hashes only: `untrusted.rs` and `ast/wrappers.rs`. 57 paths are the same.
- GitHub: both runs of `4667b52` (52432119094, 52432148961) were still queued.

## Read

- `core/src/untrusted.rs`: the whole difference to `876d2dd` and to `51814f5`, and lines 180-480, 690-800, 5640-5800 and 6380-6479: contexts, excerpts, how runs are found, unescaped, judged and masked. The rest was not read again and rests on the review of `51814f5`.
- `discovery/src/ast/wrappers.rs`: the difference, which is one test.
- `source/code.rs` lines 1-320, the difference in `source.rs`, `source/helpers.rs` and `source/lexical.rs`, `source/dynamic.rs` from line 230 to the end of `scan`, and `unredacted` in `fuzz.rs`.

## Run

| What | Size | Result |
|---|---|---|
| Texts with 25 spellings and pieces of escapes, through `fuzz_redact` of new, and masked by all three versions | 390,000 texts, 390,000 values | no failure of the target; nothing that older masks is shown; one value of 12 characters that old masked is shown (V-1) |
| The seven inputs of A-1, unchanged, each with all 256 first bytes, and 19 other spellings | 26 texts | old fails on all seven, new on none |
| C# that is valid in each reading, against the same file written out as each reading has it, both modes | 15,000 files, 82,437 findings | nothing lost that old finds, no duplicate, 9 of a reading missed (V-3) |
| C# with calls and pieces mixed freely, much of it invalid | about 24,000 files | no loss against old, no duplicate, no panic |
| Names of secrets and values around `#if`, both modes | 24,000 files | nothing shown that old masks; about 10,800 values masked that old shows; 37 shown that one reading alone masks, in code that does not compile, the same in old |
| `new` at the end of a line, 14 languages, both modes | 2,500 texts each | no loss; the gains are true calls |
| 13 shapes of C# and 5 of long lines, at 50, 100 and 200 KB (lines: to 400 KB) | 18 | all linear; new at most about 1.4 times old |
| C# of 1.9 MB: 38,000 `#if`, 100,000 deep, one part of 1.5 MB | 3 files | under 2 s and 330 MB |
| Published third-party source, 269 MB, `--no-syntax` | 5,408 results | identical in old and new |
| `cargo test -p aegisq-core --lib untrusted` | 82 tests | pass |
| `cargo test -p aegisq-discovery`: `--test call_forms`, `--lib ast::wrappers` | 35 and 9 tests | pass |
| The inputs of B-7, B-8 and B-9 | 5 files | B-8 fixed (three literals are no longer called choices); B-7 and B-9 as before, as is now written down |

## Findings

- **V-1, info, new, `untrusted.rs:5765`.** `IPWWRYDBYKJS%3d422582346989728715494345151534630096222279key"`: old masks the whole run, new only the part after `%3d`. The first part has 12 characters and is not masked alone either, and older shows the whole text. This is the wanted effect of the fix of B-5.
- **V-2, low, older, `untrusted.rs:5710`.** A value with a plain `=` after it is judged with the `=`, as it was with `%3d` before the fix. Of 400 random values each that are masked alone, new still shows with `=` after them: 82 of 396 (16 characters, base32), 40 of 398 (16, small letters and digits), 51 of 399 (20, base32), 1 of 399 (24, base32). Old and older show the same ones. The check of the fuzz target leaves out a run before `=`, so it does not fail on them. Example: `x: 9qehtlrirkjryph03ufmo=`.
- **V-3, low, older, `code.rs:260`.** A call with more than about 16 directives between its bracket and its end is not read to its end: `RSA` without its size is reported. A call by name is reported as not decided. The written limit speaks of lines of comments.
- **V-4, low, `code.rs:123-125`.** `middles` holds middle parts only, but its comment speaks of every part that no reading takes. The first part of one `#if` with the last of another in it is in no reading either:

  ```csharp
  var h = HashAlgorithm.Create(
  #if A
  #if B
  "SHA256"
  #else
  name
  #endif
  #else
  "SHA512"
  #endif
  );
  ```

  New says SHA-256 and SHA-512 and no selection; so does old. Older reports `.NET Create by name` as a selection here, so this was lost in `876d2dd` and is not restored. That the piece is missed is written down. That the call is then not said to be open is not. Suggested: take `middles` from the parts that no reading took.

The author's texts were read after this.

## What the lead missed

Added after the report of R:

- The texts of the lead had random values and no value with a known prefix, so the lead did not see **A-4**. The lead has repeated it: four of five inputs with `%2b`, `%2f` or `%3d` before the token pass in old and fail in new with every first byte, the fifth fails in both.
- "Nothing lost that old finds" holds for the generated files above, in which two different calls never stood on one line with one of them more exact. It is not so in general: **B-11**.
- "The gains are true calls" for `new` at the end of a line leaves out that a call can then be there twice: **B-12**.
- V-4 is more than low: with 32 lines of comment in the part, old reports the choice and new does not (X). It is **A-5**.
- While repeating A-4 the lead found **B-14**: the name of a secret before an escaped `=` or `:` is not seen.

In the summary, V-1 is B-17, V-2 is B-15, V-3 is B-16 and V-4 is A-5.
