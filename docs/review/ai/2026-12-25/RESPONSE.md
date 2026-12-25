# The author's answer to the review of 2026-12-25

Written 2026-12-25 by the implementing agent, after the owner approved fixing everything this review found, the signing command included. **This is not a review.** "What was done" says what the author changed; where a test is named, it passes. Whether a finding is really closed is for the next reviewer to say, who must not be the author. The reports of the review are unchanged: start at [SUMMARY.md](SUMMARY.md).

The changes made the seventh candidate, together with the process for the C parsers. Fuzzing then found two faults in it, so the eighth is the one to review. Every changed file has a new hash. Of the 33 approvals of this review, 17 are for files that are byte for byte the same in it: `ast/python.rs`, `ast/go.rs`, `ai/user_configs.rs`, `acvp.rs`, `external.rs`, `json_in.rs`, `data/fixture.rs`, and in the probe `allow.rs`, `ssh.rs`, `legacy.rs`, `tls12.rs`, `mask.rs`, `socks.rs` and the four files of `starttls/`. Nine of them are in the ledger, from the review before.

## Open

- **Corrected later the same day.** The next review found that V3-3, V3-5, V11-2, V11-3 and V11-8 were fixed in part only, which this list left out, and that the answers on V4-2, V4-6, V5-2, V5-3, V7-5, V8-4, V9-4 and V10-1 said more than was done. What became of each is in [its answer](../2026-12-25-cfbac69/RESPONSE.md#what-the-answer-of-2026-12-25-left-out-or-got-wrong).
- **U4-F1, U4-F2, U4-F3 and EXT-F3 are not fixed here.** They concern published software of others, and their details stay out of this repository. A small crafted `.tf` file can still keep a scan busy. For the problems of the C parsers (U2b-4 of the review before) the parser process is the answer: such a file no longer ends the scan or takes all memory, and it makes the scan incomplete.
- **V5-5 is not fixed.** A program whose standard output is closed cannot tell without unsafe code, which AegisQ forbids. It is written down in docs/design/signing.md. The exit status is right in that case.
- **V5-3:** of a signed file in JSON Lines, `verify` looks at the first line only.
- **V8-4 is a text, not a gate:** one weak use in the place of another of the same kind in the same file is still "unchanged", and `--fail-on-new` passes. The diff now says that the line is another one.
- **V8-1:** the place of a scan is known only inside a git repository, and only the number of `--kms-export` files is compared.
- **V7-2 is narrower than the finding:** a local of another file does not count when the argument's name says that it holds no key (`name`, `tags`, `region`, `*_id`), when it is part of a longer text, or when it goes into a function that makes one plain value. Otherwise nearly every module call would make a scan incomplete.
- **V3-4 has a rest:** a zip below 1 MB can still take about 18 seconds. **V3-7:** an archive behind a script is counted, not read. Two remarks of the review without a number are open: a key in an extra field is reported twice, and the members behind a secret OpenPGP key are counted, not read.
- **V10-4 is a text:** the probe still does not offer P-521, X448 or ffdhe in TLS 1.3. The list of what it may send is fixed in ALLOWLIST.md.
- **V2-13, V4-4, V4-7, V6-3 and V6-5 are partly fixed by design**, always so that more is reported: an unknown macro gives a low-confidence finding, `ipsec.conf` is counted and not read, some words of cipher lists are read more simply than the servers do, values of `env` are in doubt without being read, and deno is only noted.
- **V11-10:** age and subject are what a report says of itself. **V11-6, V9-1:** at the limit, the slowest inputs found take 99 and about 90 seconds.
- **The source of the new NIST rule was not read again** (SP 800-131A Rev. 2, for DSA); its quote is that of the entry beside it, and `verified_by` is empty.
- **The owner has not decided** on the stricter gates as exceptions to the stability contract ([STABILITY.md](../../../STABILITY.md#exit-codes)), nor on the gates that the review suggests for `protocols.rs`, `source.rs`, `source/imports.rs`, `algorithm/names.rs` and `cmd/policy.rs`. `binary/limits.rs`, which holds the new limit on text, is not gated either.
- **The mutation run was not repeated** on the changed engine and resolver.

## Found by the author while merging

- **A scan did not record the size of a DSA key**, so the NIST pack would have passed a real DSA-1024 certificate although the new rule was there. The size is read from the parameters of the key, or from an SSH key, and is in the name (`DSA-1024`). Such findings have a new fingerprint. A deny rule on `DSA` holds for every size.
- **A line with a finding hid the other calls on it that choose their algorithm at run time**, and only one such call was listed for each line. Each is listed now. Test: `each_call_of_a_line_is_judged_by_itself` in `silent_calls.rs`, which fails without the change.
- **Manifests with many dependencies took a time that grew with the square of their size.** Test: `a_manifest_of_many_dependencies_is_read_in_linear_time` in `deps.rs`.
- **Two panics on characters of several bytes**, found by fuzzing the seventh candidate: one in the masking rules, which is older than this review and could end a whole scan or leave the text of a comparison unmasked, and one that the fix for V2-13 brought in (names in Rust macros). [QUALIFICATION.md](../../../../fuzz/QUALIFICATION.md) has the details. Tests: `characters.rs` in `aegisq-core` and in `aegisq-discovery`, which fail without the fixes.
- **Not fixed: Java `g.initialize(1024)` in a later statement.** The key is reported as RSA without its size. This is older than the candidate, no review found it, and it was outside what the owner approved.

## The class of slow inputs

The review said that fixing the seven slow cases one by one would not end the class. There is a helper for tests now, `testing/growth.rs`: it times a mixed input at two sizes and compares the ratio, so a slow machine does not hide a quadratic case. The tests for V1-1, V2-4, V2-5, V4-5, V6-1 and V7-1 use it. That for V4-1 has a fixed limit of 3 seconds, which the old code missed (7 seconds). V11-4 and V9-1 count work instead of time. This finds the inputs that somebody thinks of; it proves nothing about others.

## Reading the tables

- Four agents wrote the fixes, each in its own area, and the lead merged them and ran inputs of their own against the result. None of them reviewed anything.
- "Fails without the fix": the old code was put back under the new test, and the test failed. For V2 and V3 all old code of the area was put back at once, not one fix at a time.
- Tests of the source code are in `crates/aegisq-discovery/tests/silent_calls.rs`, those of the archives in `archive_names.rs` beside it; others are named with their file or module.

## Findings

### Secrets in reports, and private keys (V1)

| Finding | What was done | Test | Fails without the fix |
|---|---|---|---|
| V1-1 | The first character of a line that is not white space is kept per line, not looked for at each `//` and `# ` | `untrusted::tests::settings::a_line_of_mixed_pieces_is_read_in_linear_time` | yes |
| V1-2 | Every name that `named_secret` marks counts in a lookup call; a setting that was read marks the rest of the expression (`\|\|`, `??`, `or`, `?:`, `unwrap_or…`, `.or(…)`, `getOrElse`, a fetch block); `+=`, `:=`, `\|\|=`, `??=` are `=`; defaults of options with a secret name; `${KEY:-x}`; Go struct tags | `…::the_default_of_a_secret_setting_is_masked_in_every_form` (11,780 lines, whole and line by line), guard for the other direction: `…::an_algorithm_near_a_secret_setting_stays` | yes (the guard passes on the old code too, as it should) |
| V1-3 | `redact` masks addresses as `safe_identifier` does, so evidence and version agree. `deps.rs`: checked for npm, Cargo and Maven. The AI readers keep only scheme, host and port of an address. There is no reader of lock files | `…::the_credentials_of_an_address_are_masked_in_evidence_too`, `deps::tests::a_credential_in_the_address_of_a_dependency_is_masked_everywhere` | first: yes; second: not run against the old core (it passes with the old `deps.rs`, because the fix is in core). The base binary prints both values for the review's `package.json`, the new one none |
| V1-4 | A `#` or `;` comment may follow a WireGuard key | forms in `material::shapes::tests::private_keys_without_a_pem_header_are_found_and_not_shown` | yes |
| V1-5 | The algorithm argument of a selecting call stays, whatever the result is called; `createHash`, `hashlib.new` and others were added | `…settings::the_algorithm_of_a_result_with_a_secret_name_stays` | yes |
| V1-6 | `Basic` is a credential only after `Authorization`, `:` or `=`, or in quotes after such a name | `…settings::two_identifiers_with_basic_stay_two` | yes |
| V1-7 | Items 1 and 3 in `untrusted.rs`; item 4 in `protocols.rs` (the note judges a name together with the word before it); the limit of 200 lines is stated in the module's list of limits | `…settings::words_that_name_algorithms_and_escaped_quotes`, `protocols::tests::a_password_after_a_list_is_in_no_field` | yes, both |
| V1-8 | C# verbatim strings, `dict(kty=…)` and neighbours (capitals, brackets, cut-off objects) | forms in `private_keys_without_a_pem_header_are_found_and_not_shown` | yes |

### Source code (V2)

| Finding | What was done | Test | Fails without the fix |
|---|---|---|---|
| V2-1 | Import statements are read from text whose comments, strings and docstrings are blanked, in every language, with and without syntax analysis. | `silent_calls::an_import_in_a_comment_or_a_string_decides_nothing` | yes |
| V2-2 | Brackets and commas in strings and comments are masked before matching; arguments nest deeper; `AES.new(` and other calls with unreadable arguments have a fallback rule. Same for Go, Rust, C, C#, Java, JS, PHP. | `what_stands_in_an_argument_does_not_hide_the_call`, `a_call_that_cannot_be_read_is_reported_with_what_is_known`, `an_argument_keeps_its_own_size` | yes (all three) |
| V2-3 | `(x) = 1` and `--(x)` in Java are looked for in code only; `--` must stand before its operand. | `java_text_binds_no_constant` | yes |
| V2-4 | An escape is read for a bounded number of digits. | `escapes_are_read_in_linear_time` | yes |
| V2-5 | The import statements of a line are found by binary search. | `imports_are_followed_in_linear_time` | yes |
| V2-6 | A name keeps up to 8 readings; each is matched. More count as not fully followed. | `a_name_imported_twice_keeps_both_readings`, `a_name_with_too_many_readings_is_counted` | yes |
| V2-7 | `import{a as b}from"m"` is read. | `minified_imports_are_read` | yes |
| V2-8 | Rules for Go `crypto.X.New()` and `crypto.X` as a value, `DigestUtils`, `HmacUtils`, Guava `Hashing`. | `common_digest_calls_have_rules` | yes |
| V2-9 | `::MD5(` is a function if no name stands before `::`. | `a_function_of_the_global_namespace_is_a_function` | yes |
| V2-10 | `require("crypto").createHash(x)`, `createHash(env \|\| "md5")` and `AES.new(k, mode)` are listed as runtime selections. | `a_selection_is_listed_however_the_module_is_named` | yes |
| V2-11 | A constant is seen in an inner or anonymous class if every base is a known one without constants, or a class of the file whose bases are. | `a_constant_is_seen_in_a_class_with_a_harmless_base` | yes |
| Decorators | A decorator of the same file that only calls `f(*args, **kwargs)` is followed. | `a_decorator_that_passes_its_arguments_on_is_followed` | yes |
| V2-12 | `new(...)` takes its type through `?:`, `??`, `switch`, brackets, casts and array elements, and in records. | `a_target_typed_new_is_read_in_every_place_of_a_value` | yes |
| V2-13 | A constant with one definition that an unknown macro is given: a weak value is reported with low confidence and a note; otherwise the size is unknown. | `a_constant_in_an_unknown_macro_does_not_lose_a_weak_size` | yes |

### Archives and images (V3)

| Finding | What was done | Test | Fails without the fix |
|---|---|---|---|
| V3-1 | `\` separates like `/` in every zip member name | `a_backslash_separates_in_the_names_of_a_zip` | yes (all V3 code undone) |
| V3-2 | GNU long names (`L`, `K`) end at the first NUL; PAX, global PAX and zip names too, and the member is counted | `a_long_name_ends_at_its_first_nul_byte`, `a_nul_byte_in_another_name_cuts_it_and_is_counted`, 4 cases in `names_are_those_that_the_readers_give` | yes (V3 code undone); the 4 unit cases were not run without the fix |
| V3-3 | New `binary/names.rs`: a hard link whose name leads to other rules has its target read under that name in a second pass (tar, tar.gz, layers, targets in other layers, blobs of an image); a link to a file that is nowhere is counted | `a_hard_link_is_read_by_the_rules_of_its_own_name`, `links_are_followed_as_extracting_would`, `a_hard_link_to_nothing_is_counted`, `a_hard_link_to_a_file_of_another_layer_is_read`, `hard_links_beside_the_layers_are_read`, `many_hard_links_are_quick` | yes, all six |
| V3-4 | An artefact at its cap on findings is left, the other members are counted. Text of an artefact has a budget in bytes: 16 MiB, or 16 times the artefact's size if that is more | `an_archive_is_left_at_its_cap_on_findings`, `the_text_that_is_read_of_an_archive_is_bounded_by_its_size`, `the_text_of_an_artefact_is_read_in_proportion_to_its_size` (unit) | yes, yes; the unit test is of a new function |
| V3-5 | ELF: a `.dynamic` section that is shorter than the loaded table, or has other or shorter names, is counted | `a_dynamic_table_that_the_section_headers_cut_is_counted` | yes |
| V3-6 | No ratio counts below 64 KiB inflated, for zip members as for gzip | `a_few_kilobytes_of_zeros_or_blank_lines_are_read` | yes |
| V3-7 | JMOD magic known; data behind a script counted; tar checksums with leading NULs or in base 256 read | `a_jmod_file_is_read_whole`, `an_archive_behind_a_script_is_counted`, `old_and_unusual_checksums_of_a_tar_are_known` | yes, all three |
| V3-8 | The zip end record is looked for in the last 66,022 bytes of a large file | `a_large_jar_behind_a_start_script_is_read` | yes |

### Algorithm names and server configuration (V4)

| Finding | What was done | Test | Fails without the fix |
|---|---|---|---|
| V4-1 | Excerpts of a value over many lines are masked once per line. | `protocols::tests::a_long_continuation_line_is_masked_once` | yes |
| V4-2 | A name with a part that is not understood is unknown. | `algorithm::tests::a_name_with_an_unread_part_is_not_safe` | yes |
| V4-3 | `*_by_lua_block` is skipped as a block; a wanted directive inside a quote over lines is counted as unread. | `protocols::tests::a_lua_block_hides_nothing` | yes |
| V4-4 | `default_md`, `default_bits` and the digests of `openssl.cnf` are read, and OpenVPN `cipher`, `data-ciphers`, `auth`. `ipsec.conf` proposals are counted as not analysed. | `protocols::tests::settings_of_openssl_commands_and_tunnels_are_read` | yes |
| V4-5 | Distinct names are kept in a set. | `algorithm::tests::a_long_list_of_names_is_read_in_linear_time` | yes |
| V4-6 | A prehash digest too short for its parameter set makes the name unknown. | `algorithm::tests::a_digest_shorter_than_the_parameter_set_is_not_safe` | yes |
| V4-7 | `!X` and `-X` remove the suites that name X; `@SECLEVEL=0` gives an unknown finding with a note. | `protocols::tests::suites_that_are_taken_out_are_not_offered` | yes |

### Signed reports (V5)

| Finding | What was done | Test | Fails without the fix |
|---|---|---|---|
| V5-1 | `diff --before-sha256`; without it every format says that nothing shows which baseline is meant | `signed_diff::an_older_baseline_passes_only_with_a_note_or_is_refused` | yes |
| V5-2 | `one_reading::check_any_case`, used for signed reports and CBOMs | `signed_diff::a_signed_report_with_a_key_in_another_case_is_refused`; core `keys_that_differ_only_in_case_have_no_reading`; `cbom_in::the_list_of_fields_is_whole` | yes for the first; the others were not run in the undo |
| V5-3 | `verify` refuses a report that repeats a key (exit 1) | `attest_cli`, `signed_diff` (part of the test above) | see V5-2 |
| V5-4 | "its JSON is nested too deeply to be read" | core one_reading unit test | no undo run |
| V5-5 | **Not fixed**, see "Open" | - | - |

### AI discovery, experimental (V6)

| Finding | What was done | Test | Fails without the fix |
|---|---|---|---|
| V6-1 | An import list ends at the next `import`/`from` or at any sign that no list has; it is read once | `v6_1_import_lists_and_loops_are_read_in_linear_time`, `v6_1_no_import_hides_another` | yes (3,000 pieces 0.4 s, 12,000 pieces 7.5 s) |
| V6-2 | A member with a command or an address as text is a server whatever its name; an object under one of the names, among servers, is counted | `v6_2_a_member_with_a_command_or_an_address_is_a_server` | yes |
| V6-3 | `--entrypoint`: no package on the server, the image beside it. `--python` other than a version, `UV_PYTHON`, `PIPX_DEFAULT_PYTHON`, another engine (`--context`, `-H`, `--config`, `--runtime`, `DOCKER_HOST`, ...), `-e PATH/LD_*/NODE_OPTIONS`, a shell or interpreter after the image, more uv, pip, pipx, Yarn, pnpm, Bun variables: name kept, not pinned, no registry, a note | `v6_3_another_program_is_not_the_package`; through `policy check`: `an_approved_name_does_not_approve_what_else_runs` (cli `ai_unread.rs`) | yes (`--entrypoint` undone); the new rows of the cli test were not run without the fix |
| V6-4 | The names of a `for` are read by hand | the loop shapes of the V6-1 time test | yes, alone (3,000: 0.10 s, 12,000: 1.6 s) |
| V6-5 | Read: `cmd /c X`, `npm exec`, `pnpm dlx`, `pnpx`, `yarn dlx`, `bun x`, `uv tool run`, `pipx run`, `docker container run`, flags before `run`. Other forms and shells: a note | `v6_5_every_form_of_a_launcher_shows` | yes |
| V6-6 | `holds_credential` for packages, images and the command | `v6_6_a_random_key_is_no_package_and_no_program` | yes |
| V6-7 | All names in the client's statement and the one after `as`; `setattr(c, ...)`, `Object.assign(c, ...)` | `v6_7_a_client_is_moved_through_each_of_its_names` | yes |
| V6-8 | All six forms of the report, also `Client::default()`, `https://esm.sh/openai@4`, Go raw-string imports | `v6_8_more_forms_of_a_client_are_found` | yes |

### Terraform and cloud key exports (V7)

| Finding | What was done | Test | Fails without the fix |
|---|---|---|---|
| V7-1 | The attributes of a resource are read once, not for each block | `kms::terraform::tests::many_blocks_and_modules_are_read_in_linear_time`, rewritten with the growth helper, attributes mixed with blocks, `.tf`, JSON and state | yes (JSON: 3.0 s and 53 s for four times the size) |
| V7-2 | New `kms/terraform/values.rs`: `for`, index and attribute traversals, operators, templates and heredocs, `jsondecode`/`yamldecode`/`csvdecode`; `local.x` and variable defaults of the same file are followed; a local of another file counts | `…::a_key_spec_in_any_expression_of_a_module_call_is_counted` (HCL and JSON) | yes |
| V7-3 | A key whose spec is an expression counts as not analysed. Specs written in it, or in a local or variable default it names, are reported as possible ones at medium confidence: `key_spec = (expression, possibly "RSA_2048")` | `…::a_spec_that_is_an_expression_counts_and_shows_what_it_can_be`, `…::expressions_of_the_other_resources_are_resolved_too` | yes, both |
| V7-4 | `state` of Google versions and `attributes.enabled` of Azure keys are read and noted when the key is not in normal use | `kms::cli_json::tests::the_state_of_google_and_azure_keys_is_noted` | yes |
| V7-5 | A spec the provider has beside a usage, purpose, origin, state or protection level it has is a key, also without its identifier | `…::projections_without_the_identifier_are_read` | yes |
| V7-6 | A KMS ARN in `Arn` counts like one in `KeyArn` | `…::metadata_without_a_spec_is_counted` | yes |
| V7-7 | A key that is listed and described in one file is not counted; also for aliases, Google and Azure | `…::a_key_that_is_listed_and_described_is_read` | yes |
| V7-8 | An unknown size or curve leaves the family, medium confidence, with a true note; both readers | `an_unknown_size_leaves_the_family` (in both files) | yes, both |
| V7-9 | A post-quantum template in state without a version of that key makes the scan incomplete. Key and version are matched by the `dependencies` of the version | `…::a_post_quantum_template_in_state_makes_the_scan_incomplete` | yes |
| V7-10 | The header says which rules read state | comment only | - |

### Diffs and CBOMs (V8)

| Finding | What was done | Test | Fails without the fix |
|---|---|---|---|
| V8-1 | The declared scope records the kind of target, the target's path relative to the repository root (when there is one) and the number of KMS exports; a later scan that covers less fails the gate; without a repository a warning says that the place is not known | policy `evidence::another_target_covers_less_or_is_not_known`; report `diff_identity::a_smaller_later_scope_is_inconclusive`, `cbom_in::coverage_travels_in_the_cbom`; cli `diff_scope::a_scan_of_a_part_or_of_fewer_exports_fails_the_diff_gate` | yes for the evidence and the diff_scope test; the other two were not run in the undo |
| V8-2 | Key size and security level are classified with the algorithm, the worst decides, below 112 bits is classically broken for RSA, DH, DSA and EC | `cbom_in::the_size_of_a_key_counts` | yes |
| V8-3, V11-2 | An asset without a location is a finding without one; the first that are not compared are named; no `cryptoProperties`: classified by name; not resolved while its bom-ref is there | `cbom_in::an_asset_without_an_occurrence_is_a_finding`, `an_asset_without_crypto_properties_is_classified_by_its_name`, `a_component_that_another_finding_holds_is_listed_once`, `a_component_that_lost_its_occurrences_is_not_resolved` | yes |
| V8-4 | "How to read this" says what unchanged means; the count and each listed finding say "unchanged, but the line is another one" | `report_gates::an_unchanged_finding_with_another_line_is_named` | yes |
| V8-5 | Tool name together with no occurrence | `cbom_in::a_clean_cbom_of_aegisq_is_its_own` | yes |
| V8-6 | A smaller count warns too | `report_gates::a_summary_that_counts_too_few_findings_is_named` | yes |

### Data policy, experimental (V9)

| Finding | What was done | Test | Fails without the fix |
|---|---|---|---|
| V9-1 | Categories are numbers, equal parts are classified once, copying names is counted | `data_replay::v9_1_the_steps_hold_for_bindings_and_detections_with_many_categories` (measures time per step) | yes (40 to 2171 ns a step, now 1.7 to 9.4) |
| V9-2, V9-3 | A declaration counts from `declared_on` to `review_by`, jurisdictions included; engine, lint and reference model | `data_floor::a_declaration_counts_from_the_day_it_is_made_to_the_day_it_lapses`, `data_policy::a_declaration_that_nobody_has_made_yet_reads_as_unknown`, random comparisons with such dates | yes |
| V9-4 | An equal flow is not "overridden"; a limit and a flow of one id are kept apart | `data_replay::v9_4_an_equal_flow_is_not_overridden_and_a_limit_is_not_a_flow` | yes |
| V9-5 | Texts of docs/design/data-policy.md, docs/FORMAL_POLICY_SPEC.md, docs/design/privacy-threat-model.md (P52) | text only | - |
| V9-6 | The warning limit is named with an alternative | `data_replay::v9_6_an_alternative_names_the_limit_that_only_warns` | yes |

### Probe (V10)

| Finding | What was done | Test | Fails without the fix |
|---|---|---|---|
| V10-1 | Every different chain of any handshake is reported with its own reason; a note when there is more than one | `a_certificate_of_any_handshake_is_reported`, `chains_are_told_apart_by_what_is_in_them` (`hostile_servers.rs`) | yes, both |
| V10-2 | At most 32 certificates are reported, the rest is a "Certificates not read" finding | `a_flood_of_certificates_is_cut_and_said` | yes |
| V10-3 | An answer needs a CertificateRequest, a verified signature and an alert about the certificate | `only_a_demand_for_a_client_certificate_is_an_answer` | yes |
| V10-4 | The advice names P-521, X448 and ffdhe as groups that are not tested, in place of "No action" | `groups_that_are_not_tested_are_named_in_the_advice` | yes |

### Policy rules and packs (V11)

| Finding | What was done | Test | Fails without the fix |
|---|---|---|---|
| V11-1 | A waiver has to name every algorithm of the finding and every recognised part | `rules::a_waiver_for_one_algorithm_of_a_certificate_leaves_the_other` | yes |
| V11-3 | A deny rule holds in every spelling; hints name AegisQ's spelling, for patterns with wildcards too | `rules::a_deny_rule_holds_in_every_spelling_of_a_name`; `rules::a_rule_that_can_never_match_says_why`; `policy_packs::no_example_pack_gets_a_hint_about_its_own_rules` | yes |
| V11-4 | The answer is kept per rule and set of parts, the rest is counted | rules.rs lib `the_names_in_a_report_are_looked_at_once_and_counted` | yes |
| V11-5 | `unknown` in the key-establishment rule; new rule `nist-sp800-131a-weak-dsa-key`; a scan reads the size of a DSA key or certificate (`material.rs`) | `policy_packs::the_nist_pack_does_not_pass_a_weak_key_of_unknown_use`; `material::tests::the_size_of_a_dsa_key_is_read` | yes; the second one: the old code gave no size |
| V11-6 | Steps are close to the cost: 600 rules over 20,000 files pass | `rules::ordinary_patterns_are_not_refused`, lib `a_pattern_counts_by_what_it_has_to_remember`; `rules::a_rule_for_another_directory_costs_next_to_nothing`, `the_shortcuts_match_what_the_glob_matches` | yes (the last one compares with globset and passes either way) |
| V11-7 | 3DES, DES, RC4, MD5 under "Left out" | `policy_packs::the_nist_pack_names_the_weak_ciphers_it_does_not_match` | yes |
| V11-8 | Warning with the number of `--exclude` patterns, and one for `--no-syntax` | `report_gates::a_policy_check_says_what_the_scan_was_told_to_leave_out` | yes |
| V11-9 | OIDs of DES, 3DES, RC2, RC4 and PBE | core `the_oid_of_a_weak_cipher_names_it` | not run without the fix; the old binary said `unknown` for the inputs |
| V11-10 | `policy check --max-age DAYS` and `--subject NAME` | `report_gates::a_policy_check_can_ask_for_a_recent_report_of_one_subject` | yes |
