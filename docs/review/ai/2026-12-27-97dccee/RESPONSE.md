# The author's answer to the review of `97dccee`

Written 2026-12-27 by the implementing agent. The owner had allowed it on 2026-12-25 to fix what a review finds and to pin new candidates without asking each time. **This is not a review.** "What was done" says what the author changed; where a test is named, it passes. Whether a finding is really closed is for the next reviewer to say, who must not be the author. The reports of the review are unchanged; this file is the author's.

The changes made the sixteenth candidate. Of the gated files `report/src/cbom_in.rs`, `discovery/src/ai/mcp.rs` and `discovery/src/ast/mod.rs` changed. Of those without a gate `source.rs`, `source/lexical.rs`, `source/code.rs` and one line of `lib.rs` of `discovery` changed. The other 56 gated files are byte for byte the same ([CANDIDATE.md](../../../CANDIDATE.md)).

## What the summary says about the last answer

- **"Time: 50 kinds of file … none takes more than in proportion"** was true of those 50 and said too much: T-1, T-2 and T-3 were not among them. The new test does what the summary proposes. It repeats every sign, every pair of signs and the tokens the reader knows, on one line, in 11 kinds of file.
- **"A key's safe own name is a second finding", so "rules on the name see it"** did not hold for a name with more in it, nor beside an unknown OID. It does now.

## Open

- **EXT-F3 is not fixed here.** It concerns published software of others, and its details stay out of this repository. The details of SA-1 of the review of `6edadcd` are with the owner.
- **List B, written down and not changed:** the forms of Ruby, C++, Kotlin, Groovy and JavaScript in which a call is still missed, more than some 30 lines of comments in a call, and lines of a text that are reported as code, all in [SECURITY_ASSUMPTIONS.md](../../../SECURITY_ASSUMPTIONS.md); the project's own `node_modules`, and `pipx run good` where a file or directory `good` is there, in [POLICY.md](../../../POLICY.md).
- **A comment of Ruby that starts with `#{`** and has a call in it is reported now. A line that starts so is more often part of a text than a comment, and what is in the braces of a text runs.
- **Which further files are gated** is for the owner. The review lead would gate `source/lexical.rs` and `source/code.rs`; the author has nothing against it.
- **What the last answers listed as open** is still open ([22909f2](../2026-12-27-22909f2/RESPONSE.md) and those it names).
- **The mutation run was not repeated.**

## Findings

"Fails without the fix": the new tests were run on the code of `97dccee`, and failed. The one for M-1 was run there in its first form: the present one uses a name that the old code does not have, and so does not build with it. The answers of both programs to its commands were compared instead.

| ID | What was done | Test | Fails without the fix |
|---|---|---|---|
| T-1, T-2, T-3 | A line of C# is asked first whether it is a directive; what does not close in Ruby is remembered for each bracket; a run of `@` and `$` is counted once. The reader looks at the clock at each step, so a file that takes too long counts as not analysed | `a_sign_repeated_on_one_line_is_read_in_linear_time` (all pairs, 60 KB) and `a_sign_repeated_on_a_very_long_line_is_read_in_linear_time` (single signs and tokens, 600 KB) | yes: T-2 and T-3 in both tests, T-1 in the second |
| Found by the author with that test | A run of apostrophes or backticks in C# took the square of its length too. It had come in with `97dccee`; the review did not name it | the second | yes |
| S-1, S-2 | What the grammars of C# and Java get has no sign of a comment where there is none: a line of C# that starts with `#` is given as a comment, and `/*` or `//` at the start of a part of a text block of Java | `a_text_with_the_signs_of_a_comment_hides_nothing` | yes |
| S-3, S-4 | `#{` at the start of a line of Ruby is read as code too; a line of C can go on after `\` and CRLF | the same | the same |
| List B: `#ifdef` in a call of C, `\` at the end of a line in a call of Python | The first is left out as a comment is; the second in `ast/mod.rs` | the same | the same |
| M-1 | Each launcher has its own list of flags. Each flag was tried in the real `npx`, `npm exec`, `bunx`, `uvx`, `pnpm dlx` and `pipx run`, with programs that say which one runs. A flag that is not on the list leaves the package unknown | `a_flag_of_another_launcher_does_not_name_the_package` | yes |
| M-2 | `--python` may be a version in a known form only | the same | the same |
| M-3 | A package of pipx, and what its `--spec` and `--with` name, are read as pip reads them | the same | the same |
| C-1 | The second finding is there whenever the reference does not have the name | `a_reference_takes_no_name_from_a_key` | yes |
| `docs/SECURITY_ASSUMPTIONS.md:60` | The sentence names the known cases as examples | | |

**M-3 changes what is approved.** `pipx run good@1.2.3` is no longer the package `good`, though pipx with uv behind it does read it as a version. With pip behind it, and in older versions, it is a directory, and the configuration does not say which it is. `good==1.2.3` is approved with both.

## One fault of the first version of these fixes

Before the candidate was pinned, the generator with known answers found that a line inside a block comment of C# that starts with `#` was taken for a directive. Three calls of 22,366 were lost, which `97dccee` finds. It is fixed, with a test. Each fix of S-1 so far has brought something of this kind, so a reviewer should look here first.

Then, still before the pin, an AI agent that knew nothing of the author's reasons was given the change and told to break it. That is no review either. It found:

| What | Since | Done |
|---|---|---|
| `#region **/*.cs` hid the rest of a file of C#: the first version looked only at what follows the last `*/` of such a line, and here the `*/` has the sign in it | this change | see below |
| `#region C:\src\` before a `#region src/*.cs`, or `@"` in a part that `#if` leaves out, did the same | this change | a backslash continues no line of C#; see below |
| `OpenSSL::Digest.new( #{alg}`, with the name on the next line, was lost: outside a text, `#{` does start a comment | this change | `#{` is code only at the start of a line, in the reading of one line |
| A text block of Java that begins with `/*`, after a comment with another `/*` in it | older | comments of Java are not nested there |
| `uvx cpython@3.12.3`, `bunx claude@1.0.0`, `bunx tsc@5.0.0`, `XDG_DATA_HOME` with uvx: pinned, and something else runs | older | the package is in doubt |
| A public key called `AES-128 key` with an `algorithmRef` passed `cnsa-2.0` in silence | older | the name of a cipher is a second finding; that of a hash is not (SECURITY_ASSUMPTIONS.md) |

A second such agent was given the result. It found:

| What | Since | Done |
|---|---|---|
| `#region /* Crypto */` hid the next line. The grammar takes a `/` at the end of such a line and the line break for one thing, and reads on | this change | the grammar gets each such line as a comment (`//egion …`), and of `#if`, `#elif`, `#else` and `#endif` what follows a `/*`. Nothing of the text is left for it to misread |
| `#region src/`, `#error See https://example.com/`, `#warning // TODO` did the same | older | the same |
| A key `release-rc2 signing key`, `key from seed` or `aria key` with a reference to ML-DSA-87 broke `cnsa-2.0` | this change | a cipher counts by an OID, or by a name with nothing else in it |
| `server-ML-KEM-1024` with a reference to ML-KEM-1024 had a second finding, `unknown` | this change | only for another algorithm than that of the reference |
| `uvx --python 3b1` is pinned, and uv runs a directory of that name | older | only `3.13b1` and `313b1` are versions |
| `npx dotenv-cli@7.0.0 -- npx evil`, `cross-env`, `envmcp`, `vite-node`, `nodemon`: pinned | older | a list of such packages, and any package whose arguments start a launcher. What a bridge starts keeps its own note |
| A text block of Java with `/**` and an open `${` | older | `${` is nothing in Java |
| `#if` between the parts of a call of C#, with syntax analysis | older | not fixed (SECURITY_ASSUMPTIONS.md) |
| `SSLContext.getInstance(` with `"TLSv1"` on the next line, in Kotlin, Scala and Groovy, and in Java with `--no-syntax` | older | not fixed: the versions of TLS are read line by line |
| `#region {MD5.Create()}` is reported with `--no-syntax` | this change | kept: in a string over several lines that is code |

A third one was given only what the second had led to. It found nothing in the changes for C# and Java, in 7,000 generated files and 45 written ones. In the others it found:

| What | Since | Done |
|---|---|---|
| `server-filesystem@2025.8.21 /src/docker /src/api` was no longer approved: a directory with the name of a launcher | this change | a path counts only before something that is run (`-y`, `run`, a script) |
| A key `server-ML-DSA-87` with a reference to `ML-DSA` or `HashML-DSA-87` had a second finding, `unknown` | this change | it is rated like `ML-DSA-87`, which is what it says; HashML-DSA has the same keys |
| `TripleDES key`, `ARCFOUR key`, `RC4-128 key`, `aes128key` as the name of a public key with a reference: silent | older | the usual other spellings count |
| A key `X25519MLKEM768` with a reference to `SecP384r1MLKEM1024`: silent | older | another hybrid is a second finding |
| `good@1.0.0 -- python3.12 x.py`, `good@1.0.0 "npx -y evil"`, `--verbose npx -y evil`: pinned | older | each is in doubt, and so are `fastmcp`, `mcp`, `poetry`, `nx` and thirteen more that run what their arguments say |
| `/*` on a line `#if` that ends on the line `#endif`, inside a call | this change | not fixed: this is no valid C# |

What is fixed is in the tests named above, or beside them. The generators of the first two were run again on the result. Of 5,000 files of C# with random directives none misses a call (`97dccee`: 180), and of 5,000 of Java none (777). In 15,000 more files of C#, Java and Kotlin with calls between and across such texts, nothing is lost that `97dccee` finds. Of 157,000 keys in CBOMs, under two sets of rules, none lost a violation, also after the fixes for the third agent.

The first version of the timing test did not fail on `97dccee` for T-1, whose square has a cheap step. The second test, with a line ten times as long, was added for that.

## Checked against others

- **The launchers themselves:** 286 commands: each flag of npm, bun and uv, given to `npx`, `npm exec`, `bunx` and `uvx`, and what the real program ran in each case. AegisQ names another package than the one that ran in none of those that it approves; in 6 it names the one that ran as a file or as a command of its own, beside the other. In 164 it names no package for certain, also in many where the program does run the first one: that is the safe side.
- **The same with several flags at once:** 2,680 random commands with one to four flags, `--`, stray words and up to three packages. In 1,327 of them the real program asked for a package. AegisQ was certain in 544 of these, and named every package that was asked for in each.
- **uv's `--python`:** the forms of a value that are accepted here were tried with a directory of that name beside them; uv takes none of them for the directory.

## Compared with earlier candidates

"The eleventh" is `b6f67ba` and "the fifteenth" `97dccee`.

- **Source code with a known answer:** 42,000 generated files with 105,087 calls in eight languages. The generator has the new texts now (directives of C#, text blocks of Java, `%(…)` in Ruby), and 8,000 of the files have CRLF. This candidate misses none, with and without syntax analysis; the fifteenth misses 1,830 with it and 15 without. In the 34,000 of these files that have no call in a comment, one finding is at the wrong place or of the wrong algorithm, with the fifteenth as well.
- **Calls that are only in comments:** in the other 8,000 files this one reports 1,554 findings that should not be there with syntax analysis (the fifteenth 1,645) and 2,588 without (the same).
- **Random pieces:** 40,000 files of random pieces of C#, Java, Ruby, C and Python, nearly all of them no valid code. With syntax analysis 233 files lost a finding and 4,751 have more; without it 4 and 2,391. All that was lost without it, and 193 of the 233, are on a line of C# that starts with `#`, which is no code. Of the other 40, the 14 shortest of C# were read: there it is in a comment, in a string, or in a file that is no code.
- **Source code, noise:** 12,000 files against the fifteenth: the same findings. 12,000 against the eleventh: 10 to 13 files lost one and about 1,100 have more; the lost ones were not looked at again.
- **`diff`:** 40,000 generated pairs of CBOMs against the fifteenth: 1,238 have another result, all for a key with a second finding, and in most of them the second finding is just as unchanged as the first. In 46 of them a gate fails that did not: such a key lost its size or got a smaller one. No gate that failed passes now.
- **Rules:** 40,000 generated assets, with and without waivers: no violation is gone, and there are new ones for keys that have a second finding now.
- **MCP:** 256 generated servers. All 11 that differ are commands of pipx with `@`, and none of them names a package for certain any more.
- **Real code:** 922 Rust crates, the Go, Perl and Python libraries of the test machine, the libraries of npm and two repositories: 14,188 findings with syntax analysis and 13,465 without (not counted there: the Python library), the same with the fifteenth and this one. 1,031 files with PHP: the same.
- **Time:** every sign and pair of signs, on one line of 300 KB, in ten languages without syntax analysis: none takes more than 0.6 seconds. 737 pieces of code from the tests, cut in 4,669 ways, each repeated to 200 KB: the slowest takes 4.4 seconds. 50 kinds of file, each grown to several sizes: none takes more than in proportion.
- The gates on the corpus, main and AI, pass with the same numbers as before. The recall on the sources held out is still 11.4 percent (5 of 44).

## Limits of this answer

- The author of the fixes also wrote the tests and the generators. What is not among their languages, calls and texts was not tried.
- The test of time repeats one sign, two signs or one token. A longer piece that takes the square of its length would not be seen by it, only by the clock.
- The flags were tried with the versions of the launchers on the test machine: npm 10.9, bun 1.4, uv 0.11, pnpm 9 and 10. Other versions can differ. yarn was not tried.
- Nobody independent has reviewed the changes. The three agents looked for faults and were started by the author. Each found some that the author's own generators had not, so there may be more.
