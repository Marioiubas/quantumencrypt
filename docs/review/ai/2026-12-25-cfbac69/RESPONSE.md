# The author's answer to the review of `cfbac69`

Written 2026-12-25 by the implementing agent. The owner had allowed it that day to fix what this review finds and to pin new candidates without asking each time. **This is not a review.** "What was done" says what the author changed; where a test is named, it passes. Whether a finding is really closed is for the next reviewer to say, who must not be the author. The reports of the review are unchanged: start at [SUMMARY.md](SUMMARY.md).

The changes made the ninth candidate. Every changed file has a new hash, so approvals of this review and of those before hold only for files that are byte for byte the same in it ([CANDIDATE.md](../../../CANDIDATE.md)).

## Open

- **U4-F1, U4-F2, U4-F3 and EXT-F3 are not fixed here.** They concern published software of others, and their details stay out of this repository. A small crafted `.tf` file can still keep a scan busy. This is why `vendor/hcl-edit/src/parser/expr.rs` stays without an approval.
- **U68A-4 (the rest of V8-1):** scans of two repositories that are both named "." cannot be told apart by `diff`. It needs a new field in the report, for example a digest of the id of the first commit. A proposal for the owner.
- **V8-4 against an older CBOM:** a CBOM that was written before `aegisq:weakVersions` does not list the broken versions of a protocol, so one that was added is "unchanged", with the remark on other evidence.
- **U2X-5, U2X-6, U2X-7 and U2A-5 are fixed for the common forms only.** Still silent: `SSLContext.getInstance("SSL")`; passlib `md5_crypt`; `getattr(hashlib, "md5")()`; Rust `type H = Md5`; `const s = crypto.subtle; s.digest("SHA-1", d)`; `EVP_get_digestbynid(NID_md5)`; `CryptoPP::Weak::MD5`; PHP `mhash`.
- **U1X-6 in part:** Tink key sets, keys of Tor and Dropbear, NATS seeds, BIP 32, `signify`, PEM as hexadecimal and DER as base64url are still silent. `material/shapes.rs` lists them, and COMPLETENESS_MATRIX.md, C35.
- **CB-7 is not changed** (`HMAC-SHA256-32` beside `UMAC-64`). Whether a short tag should lower the status is a decision on design.
- **C-1:** DSA stays `classically-broken` at every size. The documents now say that the status means broken **or withdrawn**. Whether it should be so is for the owner.
- **PB-6** (open files and the working directory that the parser process inherits) is written down, not changed. **PB-8:** the two sides of the parser process still compare no version, and an update of the program during a scan was not tried. **PB-4 and PB-5** were checked by hand and have no automatic test.
- **The guard for each file** does not cover memory that runs out, a stack overflow, an abort in C code, the walker of image layers outside their members, the per-user AI configurations, and all code outside discovery.
- **Terraform:** `spec = var.spec` in a module call and inputs that come from another module's outputs are silent as before; the header of `terraform.rs` says so. So are YAML and table output of the cloud programs.
- **AI discovery:** packages of other makers are not told apart in Go, Java, C# and Rust, and a client that is passed as a parameter is not followed. A secret of no known form in the place of a package or host name is still shown as that name.
- **Archives:** a symbolic link inside an archive is listed and not followed. The certificates of an APK signature are read from the public description of the format; it was tested with made files only, never with a real signed APK.
- **V10-4 is a text:** the probe does not offer P-521, X448 or ffdhe in TLS 1.3. Certificates for other server names and a third kind of key are not asked for.
- **For the owner:** whether the stricter waivers and the other points in [STABILITY.md](../../../STABILITY.md) are accepted as exceptions; which more files are gated (the lists of the summary, and `data/lint.rs`; the two new files that took over decisions of gated ones, `policy/src/document.rs` and `policy/src/beside.rs`, are gated since this change); and whether an `observe` policy that becomes `fail-closed` counts as a tightening when the baseline names the target of the reroute already.
- **The mutation run was not repeated** on the changed engine.

## What the answer of 2026-12-25 left out or got wrong

The review is right on these points. The [answer of that day](../2026-12-25/RESPONSE.md) now points here.

| Finding | What was missing | Now |
|---|---|---|
| V3-3 | A hard link before a file of its target's name was not followed, and this was not listed as open | U3A-2 = U3B-3, fixed |
| V3-5 | A program that runs could hide its libraries, not listed as open | U3A-1 and U3B-2, fixed |
| V4-2, V4-6 | The answer said more than was done: an unrated digest or part of a suite could be dropped | CA-3 and CB-4, fixed |
| V5-2, V5-3 | A field `runs` turned the check off; only the first line of JSON Lines was looked at | CB-1 and CB-2, fixed |
| V7-5 | The answer for Azure was not accepted: a key without `kid` was silent | U4A-2, U4A-3 and U45X-6, fixed |
| V8-4 | The remark was missing when CBOMs are compared | GX-4, fixed except against older CBOMs |
| V9-4 | A flow could still be called overridden by one that was not applied | U10A-5, fixed |
| V10-1 | The second certificate of a server was not seen with TLS 1.2 | U68A-1, fixed for one RSA and one elliptic-curve certificate |
| V11-2 | A certificate whose references name no component passed with a warning | the scan is incomplete now |
| V11-3 | A misspelt pattern beside one that matches was silent | U9A-2, fixed |
| V11-8 | A scope that cannot be read was lost without a word | U9A-3, fixed |

## Found by the author on the way

- **Two hangs in the reader of executables.** Entries of an ELF table of needed versions can share one chain, and many symbols can have one very long name: 64 KB took 8 seconds and twice the size twice as long, so 64 MB would take hours. Counted and bounded now. No review found them. Tests: `a_long_table_of_needed_versions_is_counted_and_not_walked`, `the_bytes_of_names_that_are_read_are_bounded`.
- **Two silent branches there:** PEM blocks of another kind, or without an end, and libraries with an unusual path. Tests: `a_pem_block_that_is_not_read_is_counted`, `a_library_is_known_by_the_last_part_of_its_path`.
- **The first file with a wrapper function paid for compiling all rules** out of its own 750 ms, so on a busy machine it could lose its syntax analysis (counted, but at random). The rules are compiled before the clock starts. No automatic test.
- **A fix of this round made long lines of Ruby slow:** each call without brackets read the rest of its line, and 270 KB took 8.5 seconds instead of 0.06. The author found it by repeating example calls, after all other tests had passed. Such a search counts against the same limit as every other argument now, and what is too far away to be read is recorded as unknown. Test: `calls_without_brackets_on_one_line_are_read_in_linear_time`.
- **`import C from "crypto-js"; C.MD5(x)` and `from hashlib import *` were silent.** Fixed.

## The three causes that the summary names

1. **A budget counts steps, not work.** `kms/terraform/values.rs` has one budget in bytes now, paid before anything is read, copied or compared. The evidence of a call is built in one pass, with a limit on its length. `testing/growth.rs` compares times at two sizes, and the new Terraform test measures memory in a process of its own. This finds the inputs that somebody thinks of; it proves nothing about others.
2. **One file can end the scan.** Each file, archive member and key export has a guard (`guarded_file` in `discovery/src/lib.rs`).
3. **Something is dropped and not counted.** The branches of `binary/` that skip were read one by one; those that were silent are counted now, or named in the documents.

Two new fuzz targets follow the advice of the summary: `scan_file`, the whole path of one file, and `redact`, the masking rules alone, with a dictionary and limits on time and memory. On the reviewed code `redact` found U1B-1 by itself after about 2,900 inputs. `scan_file` found nothing in 600 seconds, but fails on the inputs of PB-1 and U1B-1 when it is given them.

## Reading the tables

- Five agents wrote the fixes, each in its own area, and the lead merged them. None of them reviewed anything.
- "Fails without the fix": the old code was put back under the new test, and the test failed. "By the old program" means that the reviewed program was run on the same input.

## Findings

### Secrets, private keys and algorithm names (U1, C1)

Tests: F is `aegisq-core/src/untrusted/tests/forms.rs`, C `aegisq-core/tests/characters.rs`, D `aegisq-discovery/tests/characters.rs`, S `material/shapes/tests.rs`, A `algorithm.rs`.

| ID | What was done | Test | Fails without the fix |
|---|---|---|---|
| U1B-1 = U1X-1 | The start of an address is after the whole character before it (`address_start`, `ends_address`). Every index computation in the file was read; `line_value` had a range that needed the same care | F `an_address_may_follow_white_space_of_several_bytes`; C `a_character_of_several_bytes_may_stand_anywhere`; D `the_line_of_a_finding_may_have_any_character_anywhere` | yes, all three (panic at untrusted.rs:895) |
| U1A-1 | A closing `)` or `]` no longer ends an object that opened after its opener; the text is also read without the brackets in strings and comments; a key pushed out at the depth limit is reported | S `private_keys_without_a_pem_header_are_found_and_not_shown`, `the_algorithm_and_the_line_...` | yes |
| U1A-2 | `sign`, `verify`, `encode`, `decode` of JWT libraries, a bare `sign` imported from one, a literal beside `HS256` | F `the_key_of_a_token_is_masked_whatever_the_call_is_named` | yes |
| U1B-2 | Options in quotes, lists and chains; `openssl -k`/`-pass`, `curl -u`, `mysql -p`, `sshpass`, `IDENTIFIED BY`, headers of servers. Also when the command or the option stands on a line before the excerpt (`openssl enc \` and then `-k x`) | F `the_value_of_an_option_is_masked_in_quotes_and_in_a_list`, `..._on_a_line_of_its_own`; C `the_value_of_an_option_in_a_chain_of_calls_is_masked` | yes |
| U1B-3, U1X-3 | Accessors, types in brackets, comments between name and value, pairs with `to` and `->`, `CURLOPT_*`, getters, Kotlin's `get()`, `strcpy`, `"x".equals(password)` | F `a_declaration_with_a_type_...`, `what_a_function_with_a_secret_name_gives_...`, `what_the_getter_of_a_secret_property_gives_is_masked` | yes for the first two; the third was not run on the old code, but the old program shows its first line |
| U1X-2 | Random text in backticks, triple quotes and raw literals | F `random_text_is_masked_in_every_kind_of_literal` | yes |
| U1A-3 | What stands before or after a secret that it is compared with or copied to | F `what_is_compared_with_a_secret_or_copied_to_it_is_masked` | yes |
| U1A-4 | Names that end in the form of a key (`API_KEY_HEX`, `psk`) | F `a_name_that_ends_in_the_form_of_a_key_is_one` | yes |
| U1B-4 | `user:pw@/db`, also after `//` | F `the_password_of_a_short_address_is_masked` | yes |
| U1B-5 | The name of a hash, an OID and an XML name beside a secret name stay | F `the_algorithm_of_a_hash_stays_beside_a_secret_name` | yes |
| U1A-6 | In `'?token=' + 'x'` the value is masked and not the joint | F `the_value_and_not_the_joint_of_an_address_is_masked` | yes |
| U1B-6 | At most 4096 bytes of a value are read for each name in it | F `a_value_that_is_full_of_names_is_read_in_linear_time` | the old code was stopped after 60 s |
| U1A-5, U1X-4 | JWK values in backticks and as bytes; a member on each line (block YAML, TOML, HCL, properties) | S, same test as U1A-1 | yes by the old program: it finds none of these files |
| U1X-5 | PVK files and private key blobs of CryptoAPI, by content under any name; `.pvk`, `.snk` and `.keytab` are key files, so one without a readable key counts as not analysed. Bytes behind the key count as not analysed | S, same test, and `public_forms_and_words_...` | yes by the old program |
| U1X-6 | In part: a WireGuard file inside a string. The other silent forms are now listed in the module comment of `shapes.rs` | S, same test | yes by the old program |
| CA-3 = CB-3 | Beside a pre-hash name every digest has to be rated, of known strength and long enough, in any order. Unrated digests and MACs are listed; MACs beside a plain cipher too | A `a_digest_that_is_not_rated_is_not_dropped` | yes |
| CB-4 | A TLS suite of which only safe parts were read is checked for unread parts. Also `AES-256-wrap-40`, `AES-256-128-GCM`, `AES-256-CBC-MAC`, `AES-256-XTS-ESSIV` | A `a_suite_with_an_unread_part_is_not_known_to_be_safe` | yes |
| CA-4 | At most 128 bits of classical strength for DSA | A `a_long_dsa_key_has_128_bits_at_most` | yes |
| CB-6 | `AES-192-XTS` is `unknown` | A, same test as CB-4 | yes |
| CB-8 | `PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256` of Google is HashSLH-DSA with its own OID | `kms_names.rs` `gcp_algorithms_map_into_the_taxonomy` | yes |
| U9A-4 | `urn:oid:`, `oid:` and `OID.` before an OID; the OIDs of curves; `1.2.840.10045.4.2`, `1.2.840.113549.1.1.6`, `2.5.8.1.1` | `recognised.rs` `an_oid_is_recognised_however_it_is_written` | yes |

### Source code and the parser process (U2, and a guard for each file)

Tests: S is `source.rs`, I `source/imports.rs`, P `ast/process.rs`, L `lib.rs`, R `protocols.rs`. "Old program" is the reviewed one on the same input.

| ID | What was done | Test | Fails without the fix |
|---|---|---|---|
| PB-1 | The evidence of a call is built in one pass over the original text, a value is never put into a name that was put in, and its length is bounded, the note too | S `a_name_that_holds_its_value_is_put_in_once`, `the_evidence_of_a_call_is_bounded_and_takes_linear_time` | yes, both (the first aborts, 4 GB limit). Old program: exit 134, no report; new: exit 0, the other file is reported |
| Cause 2 | A guard for each file, each member of an archive or layer, each KMS export and the helpers across files. What it does not cover is under "Open" | L `a_fault_costs_one_file_and_is_counted`, `a_fault_in_a_named_export_is_counted_and_the_file_gets_the_other_rules` | yes, both. `guards_can_be_in_each_other_and_taken_away`: no (it tests the guard itself) |
| U2A-1 = U2X-1 | `name="md5"` of `hashlib.new` anywhere among the arguments | S `a_weak_algorithm_is_found_in_every_form_of_the_call` | yes |
| U2X-2 | A UTF-8 byte-order mark is taken off when text is decoded; one inside a file (joined files) and any white space may stand before an import | L `a_byte_order_mark_hides_nothing` | yes |
| U2X-3 | Comments between arguments are skipped; a call whose arguments cannot be read is recorded | S, same test as U2A-1, and `no_literal_of_a_selection_api_is_silent` | yes, both |
| U2X-4 | Languages read line by line: the lines are joined while a bracket is open. If the arguments are too far away, the call is a runtime selection | S `a_call_whose_arguments_are_far_away_is_not_silent` | yes. `calls_on_many_lines_are_read_in_linear_time`: no (it bounds the new code) |
| U2X-5, U2X-6, U2A-5 | Rules for the common forms listed there (Ruby without brackets and `OpenSSL::PKey`, PHP `hash_pbkdf2`, `openssl_sign`, `hash_hkdf`, `file_digest`, `DESKeySpec`, `SecretKeySpec`, Bouncy Castle digests, npm `md5`/`sha1`, `crypto-js/md5`, mbedTLS, `CALG_`/`BCRYPT_`/`GCRY_` constants, .NET PBKDF2, ...). Not all: see "Open" | S, same tests as U2X-3 | yes |
| U2A-2 | `hash_name` of `pbkdf2_hmac` anywhere; `subtle.digest({name: ...})` | S, same test as U2A-1 | yes |
| PB-2 | `fits` checks that a value is in the text of its call, and the total of names and values, constants, functions, shadowed and bound names | P `an_answer_with_other_names_and_values_is_refused` | yes. `the_names_of_an_analysis_are_bounded`: no (it checks that honest files are not refused) |
| U2A-3, PB-9 | Text for a name in doubt counts against the limit where it is made, so the subtraction cannot go below zero | P `text_for_a_name_in_doubt_is_bounded` | **no**: by reading, as in the review; no input was found |
| PB-4 | Without `/proc` a scan runs; files that need the parser fall back and are counted | by hand (`unshare`, `/proc` hidden): old exit 2, new exit 0 with a report, also for `--kms-export` alone. **No automatic test** | seen by hand |
| PB-5 | The parser process is not dumpable, so a core pattern that is a pipe gets nothing | by hand: `/proc/PID/mem` belongs to root. **No automatic test** | not run |
| PB-6 | Inherited descriptors and working directory: only written down, in the module comment | none | - |
| PB-7 | After 8 files in a row without an answer the parser is asked no more; every further file counts as fallen back | P `a_process_that_fails_costs_one_file_its_analysis` | yes |
| PB-8 | On Linux the parser is started as `/proc/self/exe`: the running program, also when an update replaced the file. The two sides still compare no version, and other systems have no such name | `nothing_runs.rs` shows the name that is run | the update itself was not tried |
| U2A-4 | `swanctl.conf` on one line counts as not analysed, as it does on several | R `settings_of_openssl_commands_and_tunnels_are_read` | yes |
| LEAD-1 | UTF-32 with a mark is decoded; a name that is too long or not ASCII makes the file count as not read in full | L as U2X-2, I `a_name_that_is_too_long_is_not_dropped_in_silence` | yes, both |

### Archives, images and executables (U3)

Tests of archives and images are in `aegisq-discovery/tests/archive_names.rs` and `hidden_content.rs`, those of executables in `elf_pe.rs`.

| Finding | Done | Test | Fails without the fix |
|---|---|---|---|
| U3A-2 = U3B-3 | A link that is open when it is met is looked up in all layers, so also below a later file of the same name | `a_link_before_a_file_of_its_targets_name_is_to_the_file_below` | yes |
| same, neighbours | Names that are not UTF-8 no longer fall together; what was below a replaced directory is gone; a link whose file hangs on a symbolic link is counted | `names_that_are_not_utf_8_are_told_apart`, `what_was_below_a_replaced_directory_is_gone`, `a_link_through_a_symbolic_link_is_counted` | yes (each) |
| U3B-1 | The Unicode name is compared by the rules it leads to; counted when they differ | `a_unicode_name_with_other_rules_is_counted` | yes |
| AX-1 | An entry that another directory gives under a name with other rules is counted | `a_member_with_two_names_in_two_directories_is_counted` | yes |
| U3A-1 | The dynamic table is found by its address through PT_LOAD, the last PT_DYNAMIC counts, read up to DT_NULL | `the_dynamic_table_is_the_one_at_its_address` | yes |
| U3B-2 | A table (or its names, symbols, versions, hash, relocations) without a clear place is counted | `a_table_without_a_place_in_the_file_is_counted` | yes |
| U3A-3 | Links and special files in archives are in the coverage as `link-or-special` | `links_and_special_files_in_archives_are_in_the_coverage` | yes |
| U3A-4 | A large JAR behind a start script is read as a member of a tar, a layer and a zip | `a_large_jar_behind_a_start_script_is_read_as_a_member` | yes |
| U3B-4 | No note "not in the final file system" where a symbolic link may keep the file or readers differ | `what_not_every_reader_does_is_no_reason_for_a_note` | yes |
| U3B-5 | Certificates of the APK signing block (v2, v3, v3.1) are read; other blocks are counted | `the_certificates_of_an_apk_signature_are_read` | yes |
| U3B-6 | A header that ends behind the file no longer hides the data after it | `a_section_header_does_not_hide_what_is_behind_the_file` | yes |
| U3B-7 | Attestations over 1 MiB, `docker save` layers behind a symbolic link, and hard links to names over 100 characters are complete | `an_attestation_is_read_as_a_document` (extended), `a_layer_behind_a_symbolic_link_is_read_once`, `a_hard_link_to_a_long_name_is_complete` | yes (each) |
| U3B-8 | PEM headers in tar and gzip headers and padding are counted | `a_key_in_the_headers_of_a_tar_or_a_gzip_stream_is_counted` | yes |

### Terraform, cloud keys and AI discovery (U4, U5)

Tests: K is `kms/expression_tests.rs`, A `ai/route_and_server_tests.rs`.

| Id | What was done | Test | Fails without the fix |
|---|---|---|---|
| U45X-1 | `values.rs` has a new design: one budget for each file, in bytes of text, values and members (32 for each byte of the file and 200,000 more), paid before anything is read, copied or compared. Results are kept for each name, in at most about 16 MiB. A name that is being followed is not followed again; a path has at most 32 parts, a chain 140 levels, a key 64 possible values. What is cut is counted | `crates/aegisq-cli/tests/kms_terraform.rs`, `names_with_long_paths_take_little_memory` (the program with 800 MB of address space) | yes (allocation fails at 32 KB of input) |
| U4A-1, U45X-2 | the same | K `no_shape_of_names_costs_more_than_its_size`, `a_name_that_is_not_followed_to_its_end_is_counted` | yes for a long text behind many keys, behind many modules or named often in one text, one member given often, many keys over one map, a name often in itself, and texts behind names that double. The other shapes pass with the old code too |
| U5A-1 | the mask and the language's own prefixes are checked before a literal is read; an address is read to the end of its call only | A `unfinished_literals_and_addresses_are_read_in_linear_time` | yes (0.60 s, then 12.4 s) |
| U5A-2 | whether a file is read is decided on the text without comments | A `servers_are_listed_wherever_a_client_keeps_them` | yes |
| U5A-3, U45X-8 | the host of an `http(s)` argument is the server's address (further ones are further assets), a note says so, bridges get a note | A `an_address_in_the_arguments_is_the_servers` | yes |
| U45X-3 | `unresolved` when the class comes from another module or the file itself, or an argument speaks of an address | A `a_client_that_may_go_elsewhere_has_no_default_route` | yes |
| U4A-2, U4A-3, U45X-6 | Google and Azure keys without identifier are read | K `keys_without_an_identifier_are_read` | yes |
| U4A-4, U4A-5, U45X info (modules) | names with `alg`, `spec`, `curve`, `key_type` are not exempt; texts built from parts count; `keySpec`, `key_length`, `key_bits` | K `module_arguments_that_set_a_spec_are_counted` | yes |
| U45X-4 | a key without a known spec makes the scan incomplete | K `a_key_with_a_spec_that_is_not_known_makes_the_scan_incomplete` | yes |
| U45X-5 | `1024.0` is 1024 | K `a_whole_number_with_a_fraction_is_a_size` | yes |
| U45X info (other types) | counted when they set a spec | K `resources_of_other_types_that_set_a_spec_are_counted` | yes |
| U5A-4, U5A-8 | a package that is an interpreter or launcher is not pinned; more launchers get the note | A `a_launcher_as_the_package_or_behind_a_program_is_noted` | yes |
| U5A-5 | `c["baseURL"] =`, `cs[0].base_url =`, `Reflect.set`, `defineProperty`, `d = c`, `f().with_options(...)` | A `an_address_that_is_set_later_undoes_the_route` | yes |
| U5A-6 | brackets around `await import` and `require` | A `a_class_from_an_import_in_brackets_is_found` | yes |
| U5A-7, U45X-7 | other spellings, places and file names are listed; YAML, TOML, front matter, JS/TS/Python are counted | A the test of U5A-2 and `servers_in_a_form_that_is_not_read_are_counted` | yes |
| U5A-9 | list of launchers in `docs/SECURITY_ASSUMPTIONS.md` | none (text) | - |
| U4A-6 | the choice is now stated in the header of `terraform.rs` | none (text) | - |

### Probe, reports, signing, policy rules and data policy (C2, U6 to U10)

The connections of the probe: nine as before, then at most two more, and only if every certificate seen is of one kind of key (RSA or elliptic curve). Both go to the same allow-listed target and address, inside the same time budget. No application data and no key are sent, and a certificate that is read without a handshake is never counted as verified.

| Finding | What was done | Test | Fails without the fix |
|---|---|---|---|
| CB-1, CA-1 (medium) | The kind of a document is decided in one place, `aegisq_policy::Document::of`: a top-level `bomFormat` that is not null makes a CBOM, everything else is a native report. `diff`, `attest`, `verify`, `policy check` and the claims of a report ask there. `runs` switches nothing off: a file is SARIF only if it has nothing at its top that SARIF does not have. `bomFormat` in another case is always looked for | `no_member_switches_the_check_of_a_signed_report_off`, `only_bom_format_decides` | yes (the second is of a new module) |
| CB-2, CA-2, CB-5, GX-7 (low) | `verify` refuses a signed file that starts as JSON does and cannot be read as JSON (byte-order mark, `NaN`, invalid UTF-8, UTF-16). JSON Lines are checked line by line. A table or Markdown passes as before | `a_signed_file_that_is_nearly_json_is_not_verified_unread` | yes |
| CB-9 (info) | `attest` and `diff` give one answer for `{"tool":"aegisq","bomFormat":…}` | unit test of `report_format` in attest.rs | not tried alone |
| U68A-1 = PB-3 (medium) | The certificate of the TLS 1.2 (1.1, 1.0) answer is read. One of the other kind of key is asked for. At most two more connections: see above | `second_certificate.rs` (5 tests) | yes, 4 of 5; the fifth guards against a false gap |
| U68A-2 = GX-3 (medium) | Two findings that both have a place are never one because of their component; a component is the same one only by its `bom-ref` | `a_new_place_is_new_beside_a_component_without_one` (with and without bom-ref and places, several equal ones, both orders), `a_new_place_is_new_through_the_gate` | yes |
| U68A-3 (low) | An alert that arrived before the client had finished writing is read | `an_alert_sent_before_the_client_was_done_is_read` | yes |
| U68A-5 (low) | A certificate that came before a handshake broke off is reported, with the note that nothing shows the server holds its key | `a_certificate_that_is_not_read_is_a_gap` | yes |
| U68A-6 = GX-5 (low) | The front of the list is taken with a queue | `pairing_by_component_takes_linear_time` | yes |
| U68A-7 (low) | A component whose `type` CycloneDX does not have is refused; it was counted as a library | `a_component_of_an_unknown_type_is_refused` | yes |
| GX-1 (medium) | Rules see the name together with the parameter set, curve and mode beside it (`beside.rs`). The CBOM reader dropped these fields for a name it knew exactly (`AES` + 128); it keeps them now | `a_rule_sees_what_stands_beside_the_name`, `the_shipped_policies_read_the_cbom_of_another_tool`, unit tests of `beside.rs` | yes |
| GX-2 (low) | A waiver for a name must name what stands beside it as well | `a_waiver_names_what_stands_beside_the_name` | yes |
| GX-4 (low), V8-4 | `diff`: a smaller size, fewer bits of security or one more broken protocol version is "worsened" also when priority and status are the same, for reports as well. The CBOM of AegisQ lists the broken versions in a new property, `aegisq:weakVersions` | `a_smaller_size_beside_the_name_is_worse`, `a_broken_version_added_to_another_one_is_worse` | yes |
| GX-6 (info) | Key material of an unclear type whose name says "private key" is one | `key_material_named_a_private_key_is_one` | yes |
| GX, observation on `ext-info-*` | An exact list of six names | `parses_a_kexinit` | yes |
| U9A-1 (medium) | A pattern with a wildcard over the text of a name waives only what it names. It counts for the whole name only when the name is one algorithm's own spelling | `a_wildcard_does_not_waive_what_it_does_not_name` | yes |
| U9A-2 (medium), rest of V11-3 | A pattern of a deny rule that can match nothing is named also when another pattern of the rule matched | `a_misspelt_pattern_beside_one_that_matches_is_named`, `a_misspelt_pattern_of_a_rule_that_matched_is_named` | yes |
| U9A-3 (low), V11-8 | A scope that is there and cannot be read gives a warning, so an `--exclude` is not lost | `a_scope_that_cannot_be_read_is_named` | yes |
| U9A-5 (low) | A time at the edge of the calendar is an error (exit 2) and no panic | `a_time_at_the_edge_of_the_calendar_is_an_error` | yes |
| U9A-6 (low) | A native report without `summary.total` gives a warning | `a_native_report_without_a_summary_is_named` | yes |
| U9A-7 (low) | JSON and SARIF say as well that age and subject were not checked | `every_format_says_whether_age_and_subject_were_checked` | yes |
| U9A-8 (low) | The waiver of a finding is looked for once and not for each deny rule | `a_waiver_is_looked_for_once_per_finding` | yes |
| V11-2 | A reference of a CBOM that names no component makes the coverage incomplete; it was a note | `a_dangling_reference_makes_the_coverage_incomplete` | yes |
| U10A-1, U10B-3 (low), U10A-5 = V9-4 | The list "overridden in every case": a waiver that is not applied decides nothing, and what stands in for a deny decides | `v9_4_what_decides_is_what_was_applied` | yes |
| U10A-2 (low), U10A-3 (info) | `policy lint` has two warnings, `more-jurisdictions` and `require-met-by-unknown`; the schema says what the keys mean. The decision is the same | `lint_says_what_a_requirement_lets_pass` | yes |
| U10A-4 (info) | A note when the baseline is of another date | `u10a_4_a_baseline_of_another_date_has_a_note` | yes |
| U10B-1 (medium) | A reroute to a destination that the baseline does not name for the case is `changed`, which gates as a loosening | `u10b_1_a_reroute_to_a_new_destination_is_no_tightening` (all four modes) | yes |
| U10B-2 (low) | The org policy inside an effective one is asked as if it stood alone | `u10b_2_a_request_without_a_project_keeps_the_orgs_stricter_mode` | yes |
| U10B-4 (low) | A lost category is never a tightening, also not beside a deny | `u10b_4_a_lost_category_is_no_tightening` | yes |
