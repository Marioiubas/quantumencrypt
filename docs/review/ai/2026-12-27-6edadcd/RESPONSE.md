# The author's answer to the review of `6edadcd`

Written 2026-12-27 by the implementing agent. The owner had allowed it on 2026-12-25 to fix what a review finds and to pin new candidates without asking each time. **This is not a review.** "What was done" says what the author changed; where a test is named, it passes. Whether a finding is really closed is for the next reviewer to say, who must not be the author. The reports of the review are unchanged; this file is the author's.

The changes made the thirteenth candidate. Every changed file has a new hash, so approvals of this review and of those before hold only for files that are byte for byte the same in it ([CANDIDATE.md](../../../CANDIDATE.md)).

## The causes that the summary names

1. **A fix takes a protection away.** Agreed, and most of list A came from the author's fixes for the review before. For masking the rule of the summary is now how the code works: a text that can be read in two ways is read both as the eleventh candidate read it and as the twelfth did, and what either masks is masked. For a key with a reference, what the key says of itself is a second finding beside the old one and never replaces it.
2. **Compare the old and the new program before the pin.** Done this time, with both candidates before, with waivers and with lines of several commands. It paid off: the author's first fix for RX-2 let the name of a key replace what its reference says, so rules on the reference no longer matched and a key of an unknown library called `ML-DSA-65` became safe. That version was never pinned. The numbers are below.
3. **A budget counts something other than the work.** For SA-1 there is no formula any more: a second key with an object in it is refused.
4. **A fix covers the example.** The tests run each form over a table.

## Open

- **EXT-F3 is not fixed here.** It concerns published software of others, and its details stay out of this repository. The details of SA-1 are with the owner; what the fix does is in [vendor/README.md](../../../../vendor/README.md).
- **List B, written down and not changed:**
  - `diff`: RA-3 = RX-4 (medium: "improved" when `ecb`, an OID or TLS 1.0 is no longer given), RA-4, RA-5: [STABILITY.md](../../../STABILITY.md);
  - RA-6 (the free name of a key), RA-7 (a field is compared by its first 64 characters), RX-6 = RA-8 (`[a-z]*/**`), SX-9 (medium: a bridge that is a container image is not known as one): [SECURITY_ASSUMPTIONS.md](../../../SECURITY_ASSUMPTIONS.md);
  - MX-4 (`mysql` by another path) and MX-5 (a call with `"` between backticks): the comment at the head of `untrusted.rs`.
- **List B, only listed here:** MB-4 (the name of an algorithm after `type=` in a value of a secret is hidden, on the safe side), MX-6 (time of masking, linear), the rest of XU-3, RX-5 (keys without a reference cost time), SA-5 (many `<?` in one line of PHP), SA-6 to SA-9.
- **What the last answers listed as open** is still open ([b6f67ba](../2026-12-26-b6f67ba/RESPONSE.md) and those it names).
- **Which further files are gated** is for the owner. SX-2 was in `source/lexical.rs`, which has no gate, and `source.rs` changed with it.
- **The mutation run was not repeated.**

## Findings

"Fails without the fix": the new tests were run on the code of `6edadcd`, and failed.

### Secrets in evidence (`untrusted.rs`)

| ID | What was done | Test in `untrusted/tests/thirteenth.rs` | Fails without the fix |
|---|---|---|---|
| MA-1, MA-2 = MB-3, MA-6, MX-7 | After `mysql` on a line, `-p…` and a long option with a secret name are both looked at. After a later `openssl` a long option is only an option. `-cipher` stays whole | `an_option_after_mysql_is_read_in_both_ways` | yes |
| MX-1 = MB-1 = MA-5 | A word before a call and the literal in the call are both hidden | `a_word_before_a_call_and_its_literal_are_both_hidden` | yes |
| MA-3 = MB-2 = MX-3, MA-4 = MX-2 | With `=` after a colon, what stands on both sides is hidden where either reading takes it for the value | `a_value_is_hidden_on_both_sides_of_an_equals_sign` | yes |

`two_readings_take_linear_time` passes with both. The second reading runs only where a text can be read in two ways. It makes masking of minified JavaScript up to about twice as slow; ordinary code takes the same time.

### Source lines (`source/lexical.rs`, `source.rs`, no gate)

| ID | What was done | Test in `call_forms.rs` | Fails without the fix |
|---|---|---|---|
| SX-2 = SA-3 | Whether `#` or `//` before `<?` is a comment of PHP or a text of the page is decided by what stands before it: the last tag, an HTML element, a sign of code. Where nothing tells, a call between `<?php` and the end of the line is code | `a_page_with_the_sign_of_a_comment_hides_no_call` | yes |
| SX-3, SX-5 | A line that starts inside a comment is read as one, also when the comment holds an apostrophe or a bracket | `a_line_that_starts_in_a_comment_is_read_as_one` | yes |
| SX-4 | All comments at the end of a line are left out before the line is joined with the next | `a_comment_after_the_dot_of_a_wrapped_call_is_left_out` | yes |

### Terraform and MCP

| ID | What was done | Test | Fails without the fix |
|---|---|---|---|
| SA-1 = SX-1 | Only the first key of an object may have an object in it; a second one is refused before it is compared, and the file counts as not analysed. Terraform takes no object for a key | `an_object_with_very_many_keys_is_refused_in_time` | yes |
| SA-2 = SX-6 | The search for an object also visits the collection of a `for` in a template | the same test | yes |
| SA-4 = SX-8 | What stands before a variable is read without white space and in small letters, and may be the start of a scheme | `an_address_of_a_bridge_that_is_not_read_is_never_silent` | yes |
| SX-7 | After the `@` of a Python package only `latest` or a version makes it one of the registry | `a_word_after_an_at_that_is_no_version_is_no_package` | yes |

### Reports and rules

| ID | What was done | Test | Fails without the fix |
|---|---|---|---|
| RX-1 = RA-2 | A larger number is no loss of security only for a digest, up to 512 bits | `a_larger_number_that_is_no_size_is_worse` | yes |
| RX-2 | Where the own name, OID and size of a key say something weaker than its reference, or a size that the reference does not have, the key has a second finding; so has a certificate of it, and a protocol counts both | `a_reference_hides_nothing_that_a_key_says_of_itself`, `a_key_that_refers_to_something_else_is_compared_by_its_own_name_too` | yes |
| RA-1 | The mode is taken from the name where the field says `other`: `AES-128-XTS` and not `AES-128-OTHER` | `the_mode_that_a_name_has_is_the_one_that_counts` | yes |
| RX-3 (list A2) | 128, 192 and 256 count beside every name of AES, and each number of a list | the same test, `a_number_is_the_size_that_the_family_has` | yes |

**RX-2 changes what reports show**: such a key is listed twice, once by its reference and once by its name.

## Compared with the two candidates before

"The eleventh" is `b6f67ba` and "the twelfth" `6edadcd`.

- **Masking:** more than 500,000 generated lines of names, operators, types, calls, quotation marks and commands, also several commands on a line. No line shows a value that the eleventh or the twelfth hid.
- **`diff`:** 30,000 generated pairs of CBOMs. Against the twelfth, two pairs no longer fail a gate: `128,256` beside AES is now read as two known sizes. Against the eleventh there are seven, all of kinds that earlier answers name.
- **Rules:** 8,000 generated assets with waivers. Against the twelfth, only violations of a rule on the invented name `AES-128-OTHER` are gone, and no unknown algorithm became a known one. Against the eleventh no violation became waived. Keys without a reference that name an algorithm are no longer unknown, as the last answer says (RA-6).
- **Source code:** 3,000 generated files with comments, tags and weak calls. Against the twelfth 7 files lost a finding and 610 have more; against the eleventh 8 and 72. The lost ones that were looked at are in files that no program could be, with comments or brackets that never end.
- **MCP:** only the intended changes: `name@word` is no package, and an address with white space and a variable is reported.
- **Real code:** 922 Rust crates, the Go and Python libraries of the test machine, the libraries of npm and two repositories: 14,188 findings, the same with the twelfth and this one.
- 20 inputs of earlier reviews give the same with the twelfth and this one, and 68 cases of reports, `diff` and waivers give what is wanted.
- **Time:** 50 kinds of file, each grown to several sizes: none takes more than in proportion. 4,431 pieces of code from the tests, each repeated to 200 KB: the slowest takes 5.6 seconds, as with the twelfth, and none ends a scan.
- The gates on the corpus, main and AI, pass with the same numbers as before. The recall on the sources held out is still 11.4 percent (5 of 44).

After these comparisons the change in the vendored parser was made smaller, with the same tests: the search for an object looks into the `for` itself, and the visitor of the crate is as published.

## Limits of this answer

- The author of the fixes also wrote the tests and the generators. They find what somebody thought of.
- Nobody independent has read the changes.
