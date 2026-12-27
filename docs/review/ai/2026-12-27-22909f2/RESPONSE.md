# The author's answer to the review of `22909f2`

Written 2026-12-27 by the implementing agent. The owner had allowed it on 2026-12-25 to fix what a review finds and to pin new candidates without asking each time. **This is not a review.** "What was done" says what the author changed; where a test is named, it passes. Whether a finding is really closed is for the next reviewer to say, who must not be the author. The reports of the review are unchanged; this file is the author's.

The changes made the fifteenth candidate. Of the gated files `report/src/cbom_in.rs` and `discovery/src/ai/mcp.rs` changed. Of those without a gate `source.rs`, `source/lexical.rs`, `source/dynamic.rs` and one line of `lib.rs` of `discovery` changed, and `source/code.rs` is new. The other 57 gated files are byte for byte the same ([CANDIDATE.md](../../../CANDIDATE.md)).

## What the summary says about the last answer

- **"The lost ones … all have a comment, a bracket or a tag that never ends"** was wrong: X-1 and X-2 are losses in well-formed files. The generator had no such file. The one described below makes well-formed files, whose right answer is known.
- **"A key is read by its own name whatever it refers to"** did not hold for a safe name. It does now.
- **RX-5 was said to be in SECURITY_ASSUMPTIONS.md** and was not. It is there now.

## Open

- **EXT-F3 is not fixed here.** It concerns published software of others, and its details stay out of this repository. The details of SA-1 of the review of `6edadcd` are with the owner.
- **List B, written down and not changed:** X-10 (a command of another name than the approved package) in [POLICY.md](../../../POLICY.md); X-8 and a key `ECDH` that refers to ECDSA in [SECURITY_ASSUMPTIONS.md](../../../SECURITY_ASSUMPTIONS.md).
- **Comments without syntax analysis are still over-reported**: a call in the second line of a block comment that does not start with `*` is a finding, as before. The second reading knows better, but it only adds findings and takes none away.
- **What the project's own `node_modules` holds** decides what `npx good` runs (part of A-7).
- **Which further files are gated** is for the owner. `source/lexical.rs` had a finding of list A in three reviews in a row; `source/code.rs` is new and does what several of its functions guess at.
- **What the last answers listed as open** is still open ([51814f5](../2026-12-27-51814f5/RESPONSE.md) and those it names).
- **The mutation run was not repeated.**

## Findings

"Fails without the fix": the new tests were run on the code of `22909f2`, and failed.

The two causes that the summary names were taken as the thing to fix, not the inputs:

- **One reader from the left.** `source/code.rs` reads a file once from its start and says what is code. For PHP it follows PHP's own rules for tags, comments, strings, code in strings and heredocs; for the other languages it uses the reader of whole files that imports had already; with syntax analysis it takes the comments of the tree. Each line is then read twice, as before and by what this says. What either finds is reported, so this can lose nothing that was found before.
- **Known forms instead of bad signs.** After the name of a package only a version, a range or a tag in a known form is accepted.

| ID | What was done | Test | Fails without the fix |
|---|---|---|---|
| X-1, X-2, A-4, A-5, A-6 | The second reading | `what_is_code_is_known_from_the_start_of_the_file`, with the inputs of the review | yes |
| X-5, X-6, X-9, A-7 (Kotlin, Ruby) | The same; an empty line no longer ends a call | the same, and `no_comment_between_the_parts_of_a_call_changes_what_is_found`: eight calls, 58 gaps, at each place, after each of up to six texts | yes |
| Found by the author with that test and its generator | C#: a quotation mark in a comment after `@"a\"`; `/*` in the text of `#region`, which the grammar takes for a comment. Ruby: `%q(it's)` and the like | the same, and `what_stands_before_a_call_does_not_hide_it` | yes |
| A-1 = X-3, X-4, A-7 (`uvx evil.tgz`) | Known forms only. Numbers of a version have at most 15 digits for npm and 18 for uv, a label no empty part | `what_the_launcher_runs_from_a_directory_is_no_package` | yes |
| A-2 = X-7 | The safe own name of a key is a second finding with the status `unknown`, so rules on the name see it and nothing is called safe because of it | `a_safe_name_of_a_key_is_kept_for_the_rules` | yes |
| A-3 | The size of a key without a telling name is a second finding where the reference leads to no algorithm | the same, and `a_key_that_refers_to_something_else_is_compared_by_its_own_name_too` | yes |

**A-2 changes what reports show**: more keys are listed twice. Where such a key is renamed from `ML-KEM-1024` to `ML-KEM-512`, `diff` shows one resolved and one new finding, as for a key without a reference, and `--fail-on-new info` fails.

## Checked against others

- **PHP's own tokenizer** (`token_get_all`, PHP 8.3) against the new reader: 3,000 generated files, of a sample of 600 of which PHP accepts 499, and 1,031 files with PHP of the test machine, most of them test material of this project: no difference. Of 6,000 files of random pieces 9 differ, all with a string that never ends; PHP accepts none of these 9.
- **npm's `npm-package-arg`**: of 400,000 generated names with versions none that is accepted here is a file, a directory, a git address or an alias for npm. **uv**: 400 versions that are accepted here all go to the registry.

## Compared with earlier candidates

"The eleventh" is `b6f67ba` and "the fourteenth" `22909f2`.

- **Source code with a known answer:** 42,000 generated files with 104,979 calls in eight languages, with comments, page text, and constructs that are easily misread around them. This candidate misses none, with and without syntax analysis; the fourteenth misses 6,373 with it and 8,582 without. In the 34,000 of these files that have no call in a comment, one finding with syntax analysis and two without are at the wrong place or of the wrong algorithm; the fourteenth has as many.
- **Source code, noise:** 11,000 files against the fourteenth and 11,000 against the eleventh, with and without syntax analysis. Against the fourteenth no file lost a finding, and 207 have more with it and 234 without. Against the eleventh 20 to 22 lost one and about 2,000 have more; the lost ones were not looked at again.
- **Calls that are only in comments:** in the other 8,000 files the fourteenth and this one report the same number of findings that should not be there, 1,586 with syntax analysis and 2,591 without.
- **`diff`:** 40,000 generated pairs of CBOMs against the fourteenth: no gate gives another result.
- **Rules:** 40,000 generated assets, with and without waivers: no violation is gone, and there are new ones for keys that have a second finding now.
- **MCP:** 256 generated servers: the same.
- **Real code:** 922 Rust crates, the Go, Perl and Python libraries of the test machine, the libraries of npm and two repositories: 14,188 findings, the same with the fourteenth and this one. (Without syntax analysis they were compared too, before the last changes for C# and Ruby.) The files with PHP named above: 83 findings more and none less. Five of the 83 were looked at, and are calls.
- **Time:** 50 kinds of file, each grown to several sizes: none takes more than in proportion. 4,599 pieces of code from the tests, each repeated to 200 KB: the slowest takes 5.7 seconds. The crates take 139 seconds (before: 143), and without syntax analysis 44 (before: 37), measured once each and before the last changes for C# and Ruby.
- The gates on the corpus, main and AI, pass with the same numbers as before. The recall on the sources held out is still 11.4 percent (5 of 44).

## Limits of this answer

- The author of the fixes also wrote the tests and the generators. The generator with a known answer has eight languages, some 15 calls and some 80 texts around them; what is not among them was not tried.
- Both readings can be wrong at once, where a file is no valid code or has a construct that the reader does not know.
- Nobody independent has read the changes.
