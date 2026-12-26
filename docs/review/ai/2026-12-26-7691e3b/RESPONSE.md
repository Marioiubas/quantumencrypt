# The author's answer to the review of `7691e3b`

Written 2026-12-26 by the implementing agent. The owner had allowed it on 2026-12-25 to fix what a review finds and to pin new candidates without asking each time. **This is not a review.** "What was done" says what the author changed; where a test is named, it passes. Whether a finding is really closed is for the next reviewer to say, who must not be the author. The reports of the review are unchanged: start at [SUMMARY.md](SUMMARY.md).

The changes made the eleventh candidate. Every changed file has a new hash, so approvals of this review and of those before hold only for files that are byte for byte the same in it ([CANDIDATE.md](../../../CANDIDATE.md)).

## Open

- **EXT-F3 is not fixed here.** It concerns published software of others, and its details stay out of this repository.
- **List B of the summary stays as it is**, with the exceptions under "From list B" below. What is left is limits, known and written down here or in the module texts:
  - secrets shown (parts of V-3, V-8, UA-4, UA-5, UB-5, XA-7): a branch of `match` or `case`, `includes`, `Set.of`, a local variable in a function that gives a secret, here-documents, `<<`, `by lazy`, an unquoted `#define`, `to eq`, `assert_equal`, one plain word after a small `identified by`, the end of a value after an escaped quotation mark, a value before the name in a tag. The comment of `untrusted.rs` lists them;
  - source code (XA-8, SA-3): a module name in letters of another form, `hashlib.ｍd5`;
  - reports and policy (PB-5 to PB-7, XG-4 to XG-7): spellings of names that are not known; a component whose own fields contradict each other; a changed digest of a signature (`SHA384withRSA`, then `SHA256withRSA`) is "unchanged"; a level that falls is not compared when the algorithm is not known;
  - MCP servers (XS-5, XS-6, V-9);
  - archives and programs (RB-1): an old PGP private key with a `Version:` line inside a program is passed over; `--image` walks an image without a clock (RB-3 = RA-2);
  - Terraform (HA-3, HA-4 = HB-3) and the probe (HB-2 = HA-2, XP-1, XP-3): neither the probe nor `template.rs` was changed;
  - on the safe side or without effect: UA-6 to UA-8, XG-8, RA-3, RB-2.
- **What the last two answers listed as open** is still open ([328392d](../2026-12-26-328392d/RESPONSE.md), [cfbac69](../2026-12-25-cfbac69/RESPONSE.md)), but for XA-4 = U1A-4 (a password as an array of C; the name of a *key* before braces is still not read), CB-2 and the texts of V-7. The summary names those of them that nobody ran in this round.
- **The clock is no hard limit.** Only AegisQ's own loops look at it. A single call into a library that takes long, such as the HCL parser or a regular expression, runs to its end. So does code outside discovery. The time of an artefact is no limit for a whole scan: many archives take many times that.
- **The numbers of the time of an archive are the author's choice**: 10 seconds and 30 for each MiB. Which members are read before it is up depends on the machine, so two scans of such an archive can differ. Both are incomplete.
- **Which further files are gated** is for the owner. Of the 17 findings on list A1, 5 had their cause in files without a gate, and the fixes changed those files. An approval of the gated files says nothing about them.
- **The mutation run was not repeated** on the changed engine.

## Two answers that were not accepted, rightly

- **"The clock below is the bound" (U45A-5).** It was not: no reader in `kms/` looked at the clock, and each member of an archive had one of its own. Both are changed, see V-1 and XR-1.
- **"`diff` compares strength now, for every family it knows" (X4-4).** It compared the size only where the bits were not known, and any number beside a name could be the size. Now bits, size and stated level are each compared, by kind of algorithm, see XG-1. It holds for the names that AegisQ knows, and for a test with about 33,000 pairs of names, sizes, curves, levels, versions and suites in both directions.

## The causes that the summary names

1. **A budget counts steps, not work.** Both measures that the summary proposes are in: the Terraform reader looks at the clock wherever it pays, and the members of an artefact share one time.
2. **A fix covers the example, not the cause.** For each finding the author looked for the other spellings, tables and callers first. "Other forms" below says what that found.
3. **A fix brings a new fault.** The old and the new program were run on the same files, real and generated; the numbers are below. For `diff`, the test that the summary asks for is there: every pair that failed the gate in the last candidate still fails.

## Two time tests that failed in hosted CI (LEAD-1)

Run 51948384790 of `3ee066b`, a commit that adds only documents to `7691e3b`, was red in two of ten jobs: the 2 MB tests of C# (2.7 and 2.9 s) and Rust (2.1 s) have a limit of 2 seconds. The same tests had passed for `7691e3b` itself. Two things were done, and **the limit is the same**:

- The line rules are faster: the function that finds quotation marks and comments skips to the next byte that can change something. Old and new gave the same answer on 31,216,608 generated lines. Lines without a word that a run-time selection starts with are no longer read for one.
- The tests measure what the program computes, not what passes on the clock, and repeat a run that took too long twice at most. On a shared machine, time that other programs take no longer counts. **This makes the tests less strict**: a program that waits would pass. AegisQ waits for nothing there but its own parser process, which these tests do not use. A control test shows that a run that computes for too long still fails.

## Findings

"Fails without the fix": the old code was put back under the new test, and the test failed. Two agents wrote part of the fixes, each in its own area, and the lead read and merged them. None of them reviewed anything.

### Time (V-1, XR-1, HB-1)

| ID | What was done | Test | Fails without the fix |
|---|---|---|---|
| V-1 | All definitions of a name are paid for before they are looked at, and paying looks at the clock | `many_definitions_of_one_name_are_read_in_time` | yes |
| XR-1 | The members of a top-level archive or image share 10 seconds and 30 for each MiB. After that each member is counted as not read, one warning says so, and the scan is incomplete | `the_members_of_an_archive_share_its_time`, `the_members_of_an_artefact_share_a_time_in_proportion_to_its_size` | yes: without it the first test did not end within minutes; the second tests a new function |
| HB-1 = HA-1 = XS-4 | A key that is an expression costs eight times as much of the limit for its length | `an_object_with_very_many_keys_is_refused_in_time` | yes |

`v1.tf.json` of 1 MB: 8.4 s, now 0.08 s. The zip of XR-1 (16,396 bytes, 140 members): 71 to 83 s, now 10.6 s, with 119 members counted as not read. Of 732 Rust, Java, Python and npm packages on the test machine none needed more than 9 percent of its time.

### Terraform and AI discovery (XS-1, SA-1, XS-2, XS-3)

| ID | What was done | Test | Fails without the fix |
|---|---|---|---|
| XS-1 | A block in a list in a list is read, at any depth; what is no object there makes the file "not analysed" | `a_list_in_a_list_hides_no_block` | yes |
| SA-1 | The argument after `--flag=value` is an address again; so is a variable after a flag that is not known to take a value. Whether a server is a bridge is asked of all its packages. **Not done:** an argument that is no text (`{"url": ...}`), which clients should refuse | `an_address_of_a_bridge_that_is_not_read_is_never_silent` | yes |
| XS-2 | An address with a backslash before its path is not read | `normalise_keeps_scheme_host_and_port_only` | yes |
| XS-3 | `PREFIX`, `DESTDIR` and `XDG_CONFIG_DIRS` leave the package without registry and pin. `HOME`, `cwd` and `envFile` give a note, which docs/SECURITY_ASSUMPTIONS.md says now | `u5b_5_what_can_change_the_package_shows` | yes |

### Source code (XA-1, XA-2, XA-5, SA-2)

| ID | What was done | Test | Fails without the fix |
|---|---|---|---|
| XA-1 | A backslash before CR LF goes on too | `a_continued_import_is_read_with_either_line_end` | yes |
| XA-2, XA-5 | One function says what starts a comment in each language, and all places that look for one use it; comments in `/* */` are skipped before `//` is looked for | `a_comment_at_the_end_of_a_line_is_known_in_every_language`, `a_comment_inside_a_wrapped_call_hides_nothing` | yes |
| SA-2 | A Python file with a name that has two spellings in Unicode is incomplete, and the module says so | `a_name_with_letters_outside_ascii_is_followed` | yes |

### Secrets in evidence (`untrusted.rs`)

| ID | What was done | Test | Fails without the fix |
|---|---|---|---|
| UA-1 = UB-1 = V-2 | A command in a literal is read level by level, up to four: `\"`, doubled quotation marks, the backtick of PowerShell, `\u0022`, `&quot;`. Joined literals are read on | `the_secret_of_a_command_is_masked_in_every_literal`: every command in every kind of literal, more than 7,000 lines | yes |
| UB-3 = UA-2 | `curl -u` looks for the colon first. Only two numbers and variables stay | `a_user_of_curl_that_is_a_variable_stays_with_its_password` | yes |
| UB-2 | A tab, a vertical tab and a form feed count as a space for every rule but that of random text | `any_blank_between_two_words_is_a_space` | yes |
| XA-3 | A setter is known by its first word: `with`, `set`, `use`, `add` and others, `loginWithToken`, `initWithPassword:` | `what_a_call_sets_is_masked` | yes |

Ten of the eleven tests in `untrusted/tests/eleventh.rs` that measure no time fail with the old code. The eleventh, `the_forms_that_the_comment_names_as_shown_are`, writes down what is still shown and passes with both.

- **Generated lines, 92,783:** the ninth candidate showed the secret in 62,525, the tenth in 51,074, this one in 193. None of the 193 is new. 110 are commands whose quotation marks do not pair up; the rest are values that read as variables, and forms from the list above.
- **Real sources, 120,461 files and 31.9 million lines:** 1,103 excerpts differ, 111 of them distinct, and all of these were read. Nearly all hide what a call with a secret name was given. Three hide less, none of them a secret. Some hide what is no secret, such as a project name in `WithCredentials(ctx, "us-east5", "project", creds)`. No name of an algorithm that a finding needs was lost.
- **A search with 700,000 lines of shuffled pieces found about 100 lines in which this candidate shows a secret that the ninth or the tenth hid**, against about 6,300 the other way round. An example is `-u $U:passwd Wombat9lily-NB`. Those that looked like something a person would write were fixed. The others look like nonsense, but only samples of them were read.
- **Time:** reading real sources takes about 17 percent longer for this part, single files up to twice as long.

### Reports, `diff` and the size of keys

| ID | What was done | Test | Fails without the fix |
|---|---|---|---|
| PB-1, XG-3 | Versions are compared by age, and suites by name. A 3DES suite is no SSLv3 any more. Of the versions that only one side has, the oldest decides | `a_broken_version_or_suite_more_is_worse` | yes |
| XG-1, PB-4 | Bits, size and stated level are each compared, by kind of algorithm | `a_smaller_size_is_worse_in_every_family`, `a_smaller_key_is_worse_under_every_name`, `a_lower_level_is_worse_beside_every_name` | yes |
| PB-3 | The strength is worked out once for each distinct algorithm. 100,000 occurrences: 61 s with the tenth candidate, now 1.4 s | `each_algorithm_is_worked_out_once` | tests a new function; the times are above |
| PB-2 | No number of an OID, an RFC, a FIPS or PKCS document, a version, a year or a date is a size | `a_number_that_is_no_size_is_not_read_as_one`, a table in `tests/cbom_in.rs` | yes |
| XG-2 = V-5 | `SHA-3` leaves the size open, and what stands beside it says it. The same holds for HMAC with SHA-3 | `tests/cbom_in.rs` | yes |
| V-4 (list B) | The OID of a curve is read with `urn:oid:`, `oid:` or `OID.` before it | `a_weaker_curve_is_worse_however_it_is_written` | yes |

`tests/diff_strength.rs` is the test that the summary asks for. With the old code all six of its tests fail.

**165,428 pairs of CBOMs with the gate `--fail-on-new low`.** In 9,561 the ninth or the tenth candidate fails and this one passes. They were sorted into classes, and the list of classes was read, not every pair:

- 3,137 are protocols: a newer version in the place of an older one, another spelling, or TLS 1.2 or 1.3 in addition. **TLS 1.1 in the place of TLS 1.0 failed the gate before and passes it now** ([STABILITY.md](../../../STABILITY.md) says so).
- 371 are still "worsened", but of priority `info`, which `low` does not catch: SHA-3 with 512, then 384.
- 368 are "improved", mostly where the old reading was wrong.
- The others are a larger or equal size, another spelling, or components that contradict themselves.
- **One class is a loss against the ninth candidate**, which the tenth had too: a DH component whose parameter set is `SHA-256, 1024` is not read as 1024 bits.

In 4,411 pairs only this one fails; of these, samples were read. Two kinds of false alarm are new: XMSS with a lower tree, and `DSA` beside `SHA1withRSA`, in both directions.

Reading 20,000 distinct long names (9.8 MB) takes 38 s, as in the tenth candidate.

### From list B

| ID | What was done | Test | Fails without the fix |
|---|---|---|---|
| RA-1 = XR-3 | A PEM header behind the end of a GNU long name is counted | `a_pem_header_behind_a_long_name_is_counted` | yes |
| XR-2 | The header of a PE file is looked for where the file says. A file over the size limit for text is still judged by its first 4,096 bytes; it is counted as too large | `sniffs_each_kind_by_magic` | yes |
| V-6 | Files with `context_servers` in YAML or TOML are counted, as the text said | `u5b_1_a_key_anywhere_in_yaml_or_toml_is_named` | yes |
| V-7, CB-2 | The count of a report includes suppressed findings, so the warning that docs/POLICY.md promises comes when a finding was taken out, and only then. docs/design/signing.md step 8, and T2, T13 and T31 of the threat model are corrected | `a_suppressed_finding_hides_no_finding_that_was_taken_out` | yes |
| XA-4 | The value of `char password[] = {...}` in C is hidden | `eleventh.rs` | yes |
| UA-3, UB-4, XA-6, SA-4 | Hidden now | `eleventh.rs` | yes |
| UA-4, UA-5, UB-5, XA-7, V-3, V-8 | In part; what is left is under "Open" | `eleventh.rs` | yes |

Not in the review: a value that ends in one `=` (`password: Wombat9lily=`) was shown and is hidden now. Of what is broken in a protocol, only 16 entries were kept without saying so, so `diff` did not see the 17th; the limit is 256 now, and the last of 101 is seen (`a_broken_version_or_suite_more_is_worse`, fails without the fix). A comment in `aegisq-probe/src/lib.rs`, which is approved and was left alone for that, still gives `RSA-31415926` as an example of a name; a number above 65,536 is no longer part of one.

## Compared with the tenth candidate

- Ten trees of real code and archives (Python, Ruby, Perl, Node, Maven, Gradle, a cloud SDK), 1,402 findings: the same findings with both programs; and with all changes merged, 922 Rust crates, the Go, Python, Ruby and Node trees of the test machine and three repositories: 15,501 findings, the same with both programs.
- 68 inputs of earlier reviews: the same exit status with both programs.
- The inputs of this review: every case of SA-1, XS-1 to XS-3, XA-1, XA-2, XA-5 and V-6 that passed or was silent with the old program fails, is reported or is counted with the new one, but for SA-1 with an argument that is no text.
- 50 kinds of file, each grown from 60 KB to 960 KB: none takes more than in proportion.

## Limits of this answer

- The author of the fixes also wrote the tests. Tests find what somebody thought of.
- Times are from one shared machine.
- Local fuzzing before the pin counts for nothing towards the hours of 1.0 ([fuzz/QUALIFICATION.md](../../../../fuzz/QUALIFICATION.md)).
