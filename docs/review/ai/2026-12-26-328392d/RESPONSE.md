# The author's answer to the review of `328392d`

Written 2026-12-26 by the implementing agent. The owner had allowed it on 2026-12-25 to fix what a review finds and to pin new candidates without asking each time, and on 2026-12-26 to publish the fix of the vendored Terraform parser. **This is not a review.** "What was done" says what the author changed; where a test is named, it passes. Whether a finding is really closed is for the next reviewer to say, who must not be the author. The reports of the review are unchanged: start at [SUMMARY.md](SUMMARY.md).

The changes made the tenth candidate. Every changed file has a new hash, so approvals of this review and of those before hold only for files that are byte for byte the same in it ([CANDIDATE.md](../../../CANDIDATE.md)).

## Open

- **EXT-F3 is not fixed here.** It concerns published software of others, and its details stay out of this repository.
- **List B of the summary stays as it is**, with these exceptions: U1A-2 had the same cause as U1A-1 and is fixed, and the texts that U3B-4, U3B-9, U45A-4 and U6A-3 ask for are corrected. The rest are limits, known and not hidden by a claim that is false:
  - Secrets and keys: `INSERT INTO ... VALUES` (of X1-4), U1A-4 (arrays in C), U1A-5 and X1-11 (forms of private keys in source files and in YAML's flow style), U1B-3 (a literal that goes on after a backslash), U1B-4, U1B-6 (rests of unquoted values and addresses).
  - Source code: X1-7 to X1-10 (class names written in full, Kotlin, Ruby without brackets, PHP `openssl_sign` with the hash in a variable, others), U2A-5, and a call whose own arguments go on for more than 16 lines or 2,000 bytes. A scan with such a call can say "complete".
  - Terraform: X3-2 (a key spec as the map key of a module's input), X3-3 (state with a weak key of a type that is not read), U45A-5 (a file of 2 MB can take 28 seconds; the clock below is the bound).
  - AI discovery: U45A-4 (servers in one-line YAML or TOML), U45A-6.
  - Executables and archives: U3A-2 (`DT_AUXILIARY`, `DT_FILTER`, `DT_AUDIT`), U3A-3 (two rare forms of PE files), U3B-5 (`!` in a member's name), and the rest of U3B-6: data that a section named `.comment`, or one of a type that is not loaded, takes in up to the end of the file.
  - Names, policy and reports: CA-3 = CB-1 = X4-6 (a digest in a TLS suite), CA-4 = X4-8, CB-2, U89A-4, X4-7, X4-9, X4-10.
- **What the last answer listed as open** is still open ([RESPONSE.md of that day](../2026-12-25-cfbac69/RESPONSE.md)), but for U4-F1 to U4-F3: U68A-4, V8-4 against an older CBOM, U2X-5 to U2X-7 and U1X-6 in part, CB-7, C-1, PB-6, PB-8, symbolic links inside archives.
- **The clock is no hard limit.** Each file, and each member of an archive, is given up after 120 seconds and counted. Only AegisQ's own loops look at the clock. A single call into a library that takes long, such as the HCL parser or a regular expression, runs to its end. So does code outside discovery.
- **Which further files are gated** is for the owner: the reviewer's list is in the summary. Until then an approval of the gated files says nothing about them.
- **No adversary tested the probe or the data policy** in this review. The probe changed again, so the next review has to read it.
- **The mutation run was not repeated** on the changed engine.

## The answer on GX-4 was not accepted, rightly

The last answer said "fixed" for the example that the reviewer gave: a smaller number. A weaker curve and a weaker parameter set were still "unchanged". `diff` compares strength now, for every family it knows, and a value that is gone counts as worse. The test goes through every pair of 17 spellings of curves and of the parameter sets, not through examples.

The review names the same pattern, "a fix covers the example, not the cause", for several other findings. For this round each fix began with a search for other callers, tables and spellings with the same fault. What that search found is listed below.

## The causes that the summary names

1. **A budget counts steps, not work.** Fourth round. Besides the single fixes there is now a net under all of them: a clock for each file (`aegisq_core::clock`, `FILE_SECONDS` in `discovery/src/lib.rs`), as the summary proposed. `testing/growth.rs` let quadratic code pass when its first small run was slow by chance; it now takes the best of three.
2. **A fix covers the example, not the cause.** See above.
3. **A fix brings a new fault.** The new programs were compared with the ninth candidate on the same files, real and generated. The differences are listed below.

## Three faults of the short fuzz run

The hosted run 51881838469 at `856d383` stopped three of 40 targets.

| Target | Cause | Fix | Test |
|---|---|---|---|
| `elf_pe` | Integer overflow in sums of offsets (U3B-3) | The sums saturate | `a_table_at_the_end_of_the_address_space_is_empty`; corpus input |
| `redact` | An invisible character changed what is masked (L-1) | Such characters are taken as part of the text around them | `a_run_after_an_invisible_character_is_also_read_alone`; corpus input |
| `hcl` | A time limit of the target. Most probably U4-F1 to U4-F3 or the object keys; the input was not kept, so **this could not be confirmed** | The vendored parser has three more changes ([vendor/README.md](../../../../vendor/README.md)) | `nested_heredocs_parse_in_time_proportional_to_their_depth`, `an_object_with_very_many_keys_is_refused_in_time`, `a_heredoc_ends_only_at_a_line_with_nothing_but_its_delimiter` |

## Findings

"Fails without the fix": the old code was put back under the new test, and the test failed. "By the old program" means that the ninth candidate was run on the same input. Four agents wrote the fixes, each in its own area, and the lead read and merged them. None of them reviewed anything.

### Secrets and source code (U1, U2)

| ID | What was done | Test | Fails without the fix |
|---|---|---|---|
| U2A-1 | Lines that are read as one get a space between them where they would run into one word, string or comment sign | `a_line_break_ends_a_word_in_an_open_bracket` | yes |
| U2A-2 | Reading starts again at the last line that was joined, with the brackets open there; a call that is open at the cut is read for as much again. A finding deep in a bracket shows its own line, not the start of the bracket | `a_call_is_found_on_every_line_of_a_long_bracket`, `a_call_deep_in_a_bracket_is_in_its_evidence`, `the_end_of_the_expression_before_is_not_in_the_evidence` | yes |
| U2A-3 | Names with letters of any script are followed. Only one that Python reads as another name makes the scan incomplete | `a_name_with_letters_outside_ascii_is_followed` | yes |
| X1-6 = U2A-4 | A signature with a weak digest names the digest too | `a_signature_names_its_weak_digest` | yes |
| U1A-1 = U1B-2 = X1-2, U1A-2 | All literals in what a function or property with a secret name gives are masked, but for names of algorithms and settings | `what_a_function_with_a_secret_name_computes_is_masked` | yes |
| X1-1 = U1A-3 = U1B-1 | The options are read as the commands read them: `--user=a:x`, `-su a:x`, attached values, quotes, escaped spaces, `-H`; also `openssl passwd` and `mysqladmin password` | `every_form_of_an_option_of_the_named_commands_is_masked` | yes |
| X1-3 | Assertions, `matches!`, `toBe`, `snprintf`, `in (...)` and pairs beside a secret name | `what_a_test_or_a_table_puts_beside_a_secret_name_is_masked` | yes |
| X1-4 | `PWD={...}`, `SET PASSWORD FOR`, `IDENTIFIED BY x`. **Not** `INSERT INTO ... VALUES` | `a_password_in_a_statement_or_a_connection_string_is_masked` | yes |
| X1-5 | A line that is only a comment does not end the search for the command | `a_comment_between_the_lines_ends_nothing` | yes |
| L-1 | See the fuzz run above | as above | yes |

The fix of U2A-2 brought a fault of its own, which its author found before the pin: evidence that starts in the middle of an expression could show a literal at its beginning. The third test in that row covers it.

**What it costs.** Random source files of 2 MiB take 10 to 30 percent longer. A file made of nothing but short weak calls gives a finding for each now, and one of 800 KB took 16 seconds instead of 4; the time grows with the number of findings, not faster.

**Compared with the ninth candidate** on about 6,500 generated files in 13 languages, three times: 138 to 248 fewer files show a made-up secret in their evidence, **but 16 to 43 show one that did not before.** Those that were read are calls that the ninth missed, or longer evidence, with no secret name beside the literal; not all were read. With `--no-syntax`, 6 to 11 findings of `sha1.New` in an `hmac.New` have no finding of the same family in their place; the one that was read is HMAC-SHA-1 now. The corpus gate shows no regression.

Also found on the way: a white-space character of several bytes (U+00A0, U+3000) hid the name beside a value from the rules that mask (`white_space_of_several_bytes_is_white_space`).

### Archives, images and executables (U3)

| ID | What was done | Test | Fails without the fix |
|---|---|---|---|
| U3A-1 | One budget for the names that the tables of all executables of an artefact lead to: 64 MiB and 64 bytes for each byte of the artefact. Both version tables are charged before `object` walks them. The same fault was found in two more places and fixed: PE libraries without functions, and the search for the last part of a long library name | `the_names_of_versions_are_charged_before_they_are_read`, `the_bytes_of_names_that_are_read_are_bounded`, `libraries_without_functions_are_charged_too`, `a_long_name_of_a_library_is_not_searched_for_each_symbol` | yes |
| U3B-1 | What a symbolic link says is taken apart once; links are then followed by number, 7 at most as before | `symbolic_links_lead_where_they_did_and_are_taken_apart_once` | yes |
| X2-1 | A blob in a tarball is hashed, looked at for zeros and for a zip, and parsed as JSON once, however many names it has. JSON over 2 MiB is not parsed and is counted | `a_blob_of_many_names_is_looked_at_once`, `each_name_of_a_blob_is_reported_as_before` | yes |
| U3B-2 = U3A-5 | The rules for a link's name are found out once; a name over 64 bytes is kept as its SHA-256 | `what_the_name_of_a_link_decides_is_found_out_once`, `a_long_name_has_short_rules_that_tell_it_apart` | yes |
| U3A-4 | The blocks of tar headers are searched for PEM headers, as the text said | `a_pem_header_in_the_block_of_a_header_is_counted` | yes |
| U3B-3 | See the fuzz run above. The other sums in the file were read | as above | yes |
| U3B-4, U3B-9 | The texts say what is not read | - | - |

Time of the ninth candidate and of the fix, release build: needed versions, 1 MB: 23.4 s, 0.00 s. 200 small ELF files in a zip: over 90 s, 0.01 s. PE libraries: 40.5 s, 0.04 s. 8,000 symbolic links: 9.1 s, 0.03 s. JSON layer of 18 MB under 1,024 names: over 90 s, 0.09 s. Hard links with names of 60 KB: 37.4 s and 4.5 GB, 1.7 s and 116 MB.

The same findings as the ninth candidate on `/usr/bin`, the system libraries, a JDK, Python wheels and one image that was built for this. No image from a registry was tried.

### Terraform and AI discovery (U4, U5)

| ID | What was done | Test | Fails without the fix |
|---|---|---|---|
| U4-F1 to U4-F3 | See the fuzz run above | as above | yes |
| X3-4 | No note about the state for an `ephemeral` key | `an_ephemeral_key_is_not_said_to_be_in_the_state` | yes |
| X3-1, U45A-1 | The brackets of a call are read once, for all its words. A file reads at most 16 times its own length of arguments, charged before the read; what is over is listed as `unresolved` and the scan is incomplete | `nested_calls_and_options_are_read_in_linear_time`, `an_address_in_nested_options_is_still_the_clients` | yes, for the first shape of the test, where it stops; the others were measured with the old and the new program |
| U45A-7 | A line is read once for its quotes, also in source files | `quoted_parts_are_read_once` | yes |
| U45A-2 | An address that is not read gives an asset of its own, which no list approves | `an_address_that_is_not_read_gives_an_asset_of_its_own` | yes |
| X3-5 | When names in `env` or arguments were cut, the package has no registry and no pin | `names_that_are_not_read_leave_no_pin` | yes |
| U45A-3 | Flags hide an address only for a launcher and only before the package | `an_address_after_a_flag_of_the_program_is_recorded` | yes |
| U45A-4 | The header of `mcp.rs` names the limit | - | - |

Time: X3-1 (a) 26.7 s, 0.22 s. X3-1 (b) in Go 12.3 s, 0.25 s. U45A-1, 20 files: 26.5 s, 0.68 s. U45A-7: 20.9 s, 0.07 s. 15,000 generated source files gave the same 55,172 assets as the ninth candidate; the AI corpus gate shows no regression.

### Names, policy, reports and the probe (C1, C2, U6, U8, U9)

| ID | What was done | Test | Fails without the fix |
|---|---|---|---|
| U89A-1 = X4-3 | The size of a key counts under every name and behind an OID | `the_size_of_a_key_is_seen_under_every_name`, `a_number_is_the_size_that_the_family_has` | yes; the second tests a new function |
| X4-2 | Any number from 256 to 16384 beside RSA, DH or DSA is its size; 512 behind a name stays a digest, 1990 to 2039 a year | `every_size_beside_rsa_counts`, `an_unusual_size_behind_the_name_of_rsa_counts` | yes |
| X4-5 | When the name says nothing, the fields belong to what the OID names | `the_fields_belong_to_what_the_oid_names` | yes |
| X4-4 = U89A-3 (GX-4) | `diff` compares strength; a value that is gone is worse | `a_weaker_value_beside_the_name_is_worse_by_its_strength` | yes |
| U89A-2 | Only a broken protocol version that was not there is worse | `a_protocol_is_worse_only_by_a_broken_version`, `the_versions_of_a_range_are_named` | yes; the second tests a new function |
| U9B-1 to U9B-3 | A waiver covers a field only if all of it is read as one value and the OID is of the name's family | `a_waiver_covers_no_algorithm_that_it_does_not_name` | yes |
| CA-2 | A bare 128, 192 or 256 is a parameter set only behind SLH-DSA or SPHINCS+ | `a_digest_shorter_than_the_parameter_set_is_not_safe` | yes |
| CA-1 = X4-1 | The names of the report's fields are built once per process | `many_lines_build_the_schemas_once` | yes |
| U6A-1 = CB-3 | A server that takes only TLS 1.0 or 1.1 is asked for its other certificate in each version it accepted | `both_certificates_of_an_old_server_are_reported` | yes |
| U6A-2 | A refused version in answer to the second question is a gap | two rows in `a_certificate_that_is_not_read_is_a_gap` | yes |
| U6A-3 | The threat model gives the new number of connections | - | - |

68 inputs of the reviews were run through the program: all give the expected exit status now, and 62 of them another one with the ninth candidate. No row of the G-CRYPTO snapshots changed. Comparing two CBOMs of 20,000 components takes 2.0 seconds instead of 1.5.

## Limits of this answer

- The author of the fixes also wrote the tests. Tests find what somebody thought of.
- Times are from one shared machine.
- Local fuzzing before the pin counts for nothing towards the hours of 1.0 ([fuzz/QUALIFICATION.md](../../../../fuzz/QUALIFICATION.md)).
