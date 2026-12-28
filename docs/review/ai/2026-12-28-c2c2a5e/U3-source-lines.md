# U3: how source is read

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `c2c2a5e2e8f4c20e617528899ebcd86f115cbb5447d6b2654553a9ea82fc3855` ("pin"), compared with `97dccee` ("old") and `b6f67ba` ("base"). Reports: [R](reviewers/R.md) (reviewer), [X](reviewers/X.md) (adversary), [V](reviewers/V.md) (lead). No suggested fix was built.

None of these files has a gate, so there is no verdict for the ledger.

| Path | SHA-256 | Result |
|---|---|---|
| `crates/aegisq-discovery/src/source/lexical.rs` | `65168361a8a2222cadede0d7d9e40cf6065ef08133551db64e1a93d34cf7c829` | no change needed before the campaign (V); **R asks for changes** |
| `crates/aegisq-discovery/src/source/code.rs` | `82fcd07bdf92ab28922f71ef45118bd4a6ecc203bbea4a7930f9bd179910aca3` | no finding |
| `crates/aegisq-discovery/src/source.rs` | `c68f28418b887d38b42999077fd9cfdac7b3882a297c10c75cd8755d634cdc6e` | the change only: R-1 |
| `crates/aegisq-discovery/src/lib.rs` | `156e8093f053645a07a78f073b608b69814b83935eb157f17a195e8f6e244c9b` | line 1249 only: R-3; **R asks for a change** |

## The three claims

1. **"Nothing that `97dccee` found in valid code is lost": nearly.** None of three searches of the lead (16,000 files), three of R (48,000) and those of X for valid code around a call found a loss. X found **one** call (X-3) between unbalanced texts under `#if NEVER`.
2. **"A call in a well-formed file is found whatever stands around it": no.** It fails in C#, Java and C++ (R-1 to R-4, X-1, X-2, V-1). All but X-3 are older, and the pin misses far fewer than old: for example 216 against 792 of the calls in 16,800 files.
3. **"No line takes time in the square of its length": nothing against it** in 1,160 random patterns, 360 lines of R and 190 pieces of X, up to 1 MB for the old inputs.

## Old findings

| Finding | Result |
|---|---|
| T-1, T-2, T-3 | **fixed**, also other spellings; at most 1.1 s at 1 MB |
| S-1, V-1 | **fixed**, also `#error`, `#undef`, `#:package`, byte order mark, CRLF |
| S-2 | **fixed**, also after an escape. By another way (`\u002f*`) it is still there: R-3 |
| S-3 | **fixed**, heredoc and `"…"` |
| S-4 | **fixed**, both original inputs |
| List B: `#ifdef` in C, `\` in Python, `#error {…}` in a string of C# | **fixed** |
| List B: rare literals in Ruby, C++, Kotlin, JavaScript; Groovy's comments | **answer accepted**: in `docs/SECURITY_ASSUMPTIONS.md:60` |
| The sentence there about what is missed | **answer accepted**: it calls its cases examples. See the sentences proposed below |

## Findings, all list B

| ID | Severity | Age | What | `--no-syntax` |
|---|---|---|---|---|
| R-1 = X-1 a, b | medium | older | `#if` between the parts of a C# call | found |
| R-2, X-1 c, d, V-1, 2 | low to medium | older | an open `@"` or `"""`, `/*`, or text that is not code, in a part of C# that `#if` leaves out | found |
| R-3 | low | older | `\u005c\u005c` or `\u002f*` in a Java string | found |
| R-4 | low | older | a raw string of C++ with `"` and `/*`, then a wrapped call | missed |
| R-6 | info | older | Groovy strings in single quotes | missed |
| X-2 = V-1, 3 | low | older | `${` in a Java text block, then a wrapped call | missed; found with syntax analysis |
| V-1, 1 | info | older | a single `{` and `/*` in `$$"""`, then a wrapped call with `*/` | missed; found with syntax analysis |
| X-3 | low | **new** | one C# call after unbalanced texts under `#if` | found |

The inputs, places and fixes are in the reports of the reviewers.

**Why none is on list A.** R-1 stands in `docs/SECURITY_ASSUMPTIONS.md:60`, with the way to find it. The others need two or three rare things together, and most lose only a call over several lines. R-2 is the nearest to S-1, which was on list A: it loses a call on one line. But S-1 needed one `#region src/*.cs`, and R-2 an open `@"` in dead code, then a text with `/*`, then a `*/`. The lead tried it without each of the first two, and the call was found.

**The common cause** of R-1, R-2, R-3 and X-1 is that the default mode does not use what `--no-syntax` finds. Matching both ways where the tree has an error, or a C# file has `#if`, would close most of them at once.

**Sentences for the document** (no change of code): R-2, X-1 c and d, R-3 and R-6 are in none.

## Statements of the author

- "`${` is nothing in Java": only for what the grammar gets. With `--no-syntax` Java is read as Kotlin (X-2).
- "This candidate misses none, with and without syntax analysis": true of the author's generator, not of ours.
