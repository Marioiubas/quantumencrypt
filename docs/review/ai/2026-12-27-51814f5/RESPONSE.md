# The author's answer to the review of `51814f5`

Written 2026-12-27 by the implementing agent. The owner had allowed it on 2026-12-25 to fix what a review finds and to pin new candidates without asking each time. **This is not a review.** "What was done" says what the author changed; where a test is named, it passes. Whether a finding is really closed is for the next reviewer to say, who must not be the author. The reports of the review are unchanged; this file is the author's.

The changes made the fourteenth candidate. Three files of the implementation changed: `report/src/cbom_in.rs` and `discovery/src/ai/mcp.rs`, which are gated, and `discovery/src/source/lexical.rs`, which is not. The five files that this review approved are byte for byte the same ([CANDIDATE.md](../../../CANDIDATE.md)).

## What the summary says about the last answer

The four statements that it calls too wide were too wide. In particular:

- **"No line shows a value that the eleventh or the twelfth hid"** held for the generated lines only. MA13-1 and MX-2 are two that do.
- **RX-2 of the last review was not closed**, only where the reference leads to an algorithm. The test had a component with the name of a library and the type of an algorithm. It now has the component that the finding named.
- **The comparison of source files did not contain SX-1**, because the generator had no text of a page that ends like code. It has now.

## Open

- **EXT-F3 is not fixed here.** It concerns published software of others, and its details stay out of this repository. The details of SA-1 of the review of `6edadcd` are with the owner. The inputs of that finding were run again, as this review asks: the parser of the thirteenth and of the fourteenth candidate refuses them at once, and the scan is incomplete.
- **MA13-1 and MA13-2 (list A2) are not fixed.** `untrusted.rs` is approved as it is. A change would need a new review of the file in which most faults were brought in by earlier fixes, for lines that nobody has seen outside a test. They are written down with MX-3 in [SECURITY_ASSUMPTIONS.md](../../../SECURITY_ASSUMPTIONS.md) ("Hiding secrets in evidence works by patterns").
- **List B, written down and not changed:** SA-4, SA-5, SX-6 = SA-6, SA-7, RX-5 in [SECURITY_ASSUMPTIONS.md](../../../SECURITY_ASSUMPTIONS.md); RX-6 = RA-3n in [POLICY.md](../../../POLICY.md).
- **List B, only listed here:** MB-4 (`policy test` cleans the paths that it prints of control characters only), MA13-3, MA13-4, MB-3, MX-2, MX-4, SX-5, RA-2n (`diff` says "worsened" where one of several occurrences without a line number goes away), RA-5n, RA-6n.
- **PHP has no state from line to line.** The summary proposes one. Whether a `#` before `<?php` is a comment is still decided from the line. Where the line does not tell, both readings are now looked at by the rule that was there before; what is left is in SECURITY_ASSUMPTIONS.md.
- **What the last answers listed as open** is still open ([6edadcd](../2026-12-27-6edadcd/RESPONSE.md) and those it names).
- **Which further files are gated** is for the owner. SX-1 was in `source/lexical.rs`, which has no gate, as SX-2 of the last review was.
- **The mutation run was not repeated.**

## Findings

"Fails without the fix": the new tests were run on the code of `51814f5`, and failed.

| ID | What was done | Test | Fails without the fix |
|---|---|---|---|
| SX-1 = SA-1 | Text of a page that ends like code (`;`, `)`, `$` and others) before `#` or `//` no longer decides that this is a comment | `a_page_with_the_sign_of_a_comment_hides_no_call` in `call_forms.rs`, with nine texts and the line of the finding | yes |
| SA-3 | An apostrophe in a comment opens no literal, where the end of the comment is looked for | `a_line_that_starts_in_a_comment_is_read_as_one` | yes |
| SX-3 | In JavaScript a `/` before a blank starts no regular expression | the same | yes |
| SX-4 | The line that ends a block comment loses its own `//` comment before it is joined | the same | yes |
| RX-1 = RA-1n, RX-3 | What a key says of itself is read whatever its reference leads to: a library, another key, itself, nothing, or an algorithm that is broken for another reason. It is a second finding where it is weaker, or names a family, size or curve that the reference does not have | `a_key_is_read_by_its_own_name_whatever_it_refers_to`, `a_key_that_refers_to_something_else_is_compared_by_its_own_name_too` | yes |
| RX-2 | A key without a `bom-ref` is read like one with it | the same two | yes |
| SX-2 = SA-2 | For uv, a blank beside or before the `@`, and every `@` in `--with`, names no package. Tried with uvx 0.14.0: these run a directory of that name. The old test expected the wrong answer and is corrected | `a_word_after_an_at_that_is_no_version_is_no_package` | yes |
| SX-7 | A version of npm with a variable in it names no package | the same | yes |
| RX-4 = RA-4n | The message says that the occurrences of the CBOM give too many findings | none; text only | no |

**RX-1 changes what reports show**: more keys are listed twice, once by the reference and once by the own name. A generic elliptic name (`EC`) beside a curve is no second finding. A key without a `bom-ref` whose name is one of a safe algorithm (`ML-DSA-65`) was unknown and is now safe, as one with a `bom-ref` was before.

The four inputs of list A were run as the reports give them, on both programs: `51814f5` misses each, and this candidate finds it (`scan`, `policy check` with exit 1, and `diff --fail-on-new low` with exit 1). `uvx good@1.2.3` and `uvx --from good==1.2.3 good` are still the approved package.

## Compared with earlier candidates

"The eleventh" is `b6f67ba`, "the twelfth" `6edadcd` and "the thirteenth" `51814f5`.

- **Source code, generated:** 15,000 files against the thirteenth, 9,000 against the twelfth and 6,000 against the eleventh, with and without syntax analysis. Files that lost a finding: 11, 31 and 18; files with more: about 3,900 against the thirteenth. The lost ones were cut down to their smallest form: all have a comment, a bracket or a tag that never ends. Of 210 well-formed files with the same pieces this candidate finds the call in all; the twelfth missed it in 14.
- **`diff`:** 80,000 generated pairs of CBOMs against the thirteenth. In 14 a gate no longer fails, all of one kind: the name of a key and its reference contradict each other, and its size grew or was added. The second finding for the own name was there before the change too, so it is no longer new. Against the eleventh there are cases of kinds that earlier answers name.
- **Rules:** 40,000 generated assets, now also keys without a `bom-ref` and references to libraries, with and without waivers. Where a violation is gone, the same key has one for a status that is worse, because its size now counts.
- **MCP:** 512 generated servers. The only changes are packages that are no longer named.
- **Real code:** 922 Rust crates, the Go, Perl and Python libraries of the test machine, the libraries of npm and two repositories: 14,188 findings, the same with the thirteenth and this one.
- **Findings of earlier reviews:** 20 inputs give the same with the thirteenth and this one, and 68 cases of reports, `diff` and waivers give what is wanted.
- **Time:** 50 kinds of file, each grown to several sizes: none takes more than in proportion. 4,494 pieces of code from the tests, each repeated to 200 KB: the slowest takes 6.1 seconds, and none ends a scan.
- The gates on the corpus, main and AI, pass with the same numbers as before. The recall on the sources held out is still 11.4 percent (5 of 44).

## Limits of this answer

- The author of the fixes also wrote the tests and the generators. They find what somebody thought of, as SX-1 shows.
- Nobody independent has read the changes.
