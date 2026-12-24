# The author's answer to the review of 2026-12-23

Written 2026-12-24 by the implementing agent, after the owner approved fixing everything the reviewers found, the two G-CRYPTO areas included. **This is not a review.** "Fixed" means that the author changed the code or the text and, where a test is named, that the test passes. Whether a finding is really closed is for the next reviewer to say, who must not be the author. The reports of the review are unchanged: start at [SUMMARY.md](SUMMARY.md).

## Open

- **U4-F1, U4-F2, U4-F3 and EXT-F3 are not fixed here.** They also concern published software of others, so their details stay out of this repository until the owner decides about telling the maintainers. Until then a small crafted `.tf` file can still keep a scan busy (U4-F1).
- **P0A-F20 (key commitment, C5)** needs a choice by a cryptographic reviewer. The design states the gap and the options.
- **U78-F12 is documented, not changed:** a provider program inherits the environment, and the run as a whole has no time limit.
- **C1-F8 is fixed in part.** A name AegisQ does not know, given to a selection API that only the runtime rules know (`EVP_MD_fetch(NULL, "x", NULL)`), is still silent.
- **U4-F10 has a limit:** the inputs of Terraform modules are not followed. Module calls that set a key size or type are counted as not read, others are silent.
- **The corpus gate fails.** `EdDSA` is no longer read as Ed25519 (C1-F12), but the labels of two JWT libraries say Ed25519, so the exact-name count falls by one in Go and in JavaScript. No labelled call is newly missed. The author changed neither the labels nor the baseline.
- The points the reviewers raised without a finding number are answered only where a row below says so. One is known to be unchanged: a private key under `__pycache__`, `.mypy_cache` or `.svn` is not scanned, because those directories are skipped.

## Reading the tables

- "Red" gives what the new test showed on the code before the fix. Where it is missing, the failure on the old code was shown by the reviewers, not again by the author.
- C, H, K and LF are the test files `hidden_content.rs`, `hostile_servers.rs`, `hidden_keys.rs` and `literal_forms.rs`; "CLI" is `crates/aegisq-cli/tests/`. For U6, C is `probe_cli.rs`.
- For the designs, ARCH is privacy-architecture.md, POLICY data-policy.md, DLP pseudonymization-dlp.md, VL vault-and-ledger.md and TM privacy-threat-model.md. AT-nn are *planned* tests in P0A_ADVERSARIAL_TEST_PLAN.md: the code they are for does not exist.

## Findings

### Algorithm names and classification (G-CRYPTO)

| Finding | Result | What changed | Test |
|---|---|---|---|
| C1-F1 | fixed | Suite names without a key-exchange prefix give RSA; TLS 1.3 names do not. PSK, SRP, GOST and Kerberos suites name their exchange or give "Unrecognised key exchange" | unit tests; snapshot `every_older_suite_has_its_key_exchange` (358 IANA and 230 OpenSSL suites); protocols.rs `suites_with_rsa_key_exchange` |
| C1-F2 | fixed | `alg::tls_group_list` reads `:`, `/`, `*`, `?`, `-`, `DEFAULT` as OpenSSL 3.5; used in protocols.rs and for C calls in source.rs. Names that are not classified give an `unknown` finding, no longer nothing | protocols.rs `openssl_group_list_syntax`; source.rs `rules_keep_the_variant_the_call_names` |
| C1-F3 | fixed | New reader `algorithm/names.rs`: a name with a part that is not understood is unknown, never its digest | snapshot `a_name_with_a_public_key_part_is_never_only_safe`, 994 names in `tests/names/review.txt` |
| C1-F4 | fixed | Single DES in suites | snapshot |
| C1-F5 | fixed | MAC of a suite, PBKDF2 and HKDF with SHA-1 map to HMAC-type entries, reduced-margin | unit tests, snapshot |
| C1-F6 | fixed | UMAC-128 is reduced-margin | snapshot |
| C1-F7 | fixed | Drafts keep their names, no OID, no level, reduced-margin; no guessed parameter set (C# `MLKem` too) | `drafts_keep_their_names`; source.rs |
| C1-F8 | fixed in part | EC, ElGamal, XDH, MD2, RC2, SHA are classified. A call that is certainly one of a cryptographic API and takes a name AegisQ does not know is a finding "Unrecognised algorithm name", status unknown, with a note; also an unknown or unreadable entry of an OpenSSL group list. | source.rs `rules_keep_the_variant_the_call_names`. LF `c1_f8_…`. |
| C1-F9 | fixed | SHA-512/224 and SHA-512/256 have own rows; Go `sha512.New512_256` and `New384` are read | same |
| C1-F10 | fixed | Levels of SHA-224, SHA3-224, SHAKE128 as in NIST IR 8547 Table 8; SHAKE128 reduced-margin | snapshot |
| C1-F11 | fixed | Only 224, 256, 384, 512 for SHA-3; other sizes unknown | unit tests |
| C1-F12 | fixed | P-521 hybrids, composites (`ML-DSA-44+ECDSA-P256`), brainpool t1, SM2, P-256K keep what they name | unit tests, snapshot |
| C1-F13 | fixed | `SYMMETRIC_DEFAULT` carries a note: SM4 in the AWS China Regions | kms_names.rs |
| C1-F14 | fixed | FN-DSA: "selected, not yet published". Its status stays quantum-resistant (owner may decide otherwise) | snapshot |
| C1-F15 | fixed | SP 800-56B r2 strengths. The CBOM leaves `nistQuantumSecurityLevel` out where no category is stated, instead of 0 | snapshot, goldens |

### Example policy packs

| Finding | Result | What changed | Test |
|---|---|---|---|
| PP-F1 | fixed | Companion rules on `classically-broken` by family, and for SSL/TLS before 1.2 (sibling found here: `ssl_protocols TLSv1.1` passed all packs in 2036) | cli/tests/policy_packs.rs `a_weaker_key_does_not_pass_where_a_stronger_one_fails` (failed with the old packs) |
| PP-F2 | fixed | The rule matches signatures in `Firmware*` scopes, labelled an interpretation; POLICY.md corrected. No detector for code signing was written | `the_software_upgrade_rule_matches_signatures_in_a_firmware_scope` (failed before) |
| PP-F3 | fixed | SHA-1, MD5, truncated SHA-2, BLAKE and others are in the hash rule. HMAC and KDF hashes are listed as left out | `the_cnsa_pack_flags_what_the_suite_does_not_hold` (failed before) |
| PP-F4 | fixed | Rules for SHA-3, other ciphers, other post-quantum schemes and drafts; HSS, XMSS^MT and unsized names listed as left out | same |
| PP-F5 | fixed | Header: pending is not allowed, CNSA 1.0 applies until then | text |
| PP-F6 | fixed | Version, document number, pages and SHA-256 in the header and in VISION_REVIEW.md | text |

### Keys, certificates and secrets in reports

| Finding | Result | What changed | Test |
|---|---|---|---|
| U1-F1 | fixed | One linear scanner masks base64url, hex with separators, split literals, PEM bodies, JWK private members, tokens, values of secret names, key arguments | `untrusted::tests::no_secret_shape_survives_an_excerpt_a_name_or_a_message`, CLI `untrusted_output::no_piece_of_a_secret_is_in_any_output` |
| U1-F2 | fixed | The whole file is searched for a PEM header before it is skipped as binary (UTF-16 too) | `u1_f2_a_nul_byte_does_not_hide_a_pem_block` |
| U1-F3 | fixed | MD2 and MD4 signature OIDs; the digest in RSASSA-PSS parameters, absent means SHA-1 (RFC 4055 section 3.1); unknown or unreadable: a note | material.rs `the_digest_inside_pss_parameters_is_read`, `md2_and_md4_signatures_are_broken` |
| U1-F4 | fixed | Reading starts again at a nested BEGIN; every block that does not decode is counted, except a quoted header or template without data in a source or text file | `u1_f4_a_mentioned_header_hides_nothing_and_every_cut_block_counts` |
| U1-F5 | fixed | Names cleaned when stored and again in each writer | `u1_f5_a_hostile_certificate_name_is_stored_without_control_characters`, `names_from_outside_are_made_safe_when_stored`, CLI `a_hostile_name_changes_nothing_around_it` |
| U1-F6 | fixed | All headers on a line | `u1_f6_every_private_key_on_a_line_is_reported` |
| U1-F7 | fixed | Escaped and concatenated bodies, TRUSTED and X509 labels, labels with a hyphen, PGP, PuTTY and ssh.com keys are read or counted | `u1_f7_other_forms_of_pem_are_read_or_counted` |
| U1-F8 | fixed | DER certificates, public and private keys are recognised by structure under any name; an unreadable key file is a coverage failure with a warning | `u1_f8_der_is_recognised_under_any_name` |
| U1-F9 | fixed | Objects after the first are read, other data is counted | `u1_f9_what_follows_the_first_object_is_read_or_counted` |
| U1-F10 | fixed | Unknown key type, curve or explicit parameters: noted with the OID and counted; the certificate no longer shows its signature's algorithm as its key | `u1_f10_an_unknown_key_type_or_curve_is_named_and_counted` |
| U1-F11 | fixed | SSH key types come from a fixed list; other fields through `safe_name` | `u1_f11_no_free_text_reaches_a_key_type` |
| U1-F12 | fixed | Exact RSA sizes, P-521 is 521, at most 2000 findings per file (more is counted), a PEM after long text is read | `u1_f12_sizes_are_exact_and_the_output_is_bounded`, `pem_and_der_reading_is_linear` |

### Source code

| Finding | Result | What changed | Test |
|---|---|---|---|
| U2-F1 | fixed | A constant's value is shown only when it is a size or names algorithms; else its name stands in the evidence, and the note says the value is not shown. The line of a runtime selection is redacted | `u2_f1_the_value_of_a_key_constant_is_not_copied`, `u2_f1_the_evidence_of_a_line_is_redacted` |
| U2-F2 | fixed | Only the comment at the start of a line is removed (`source/lexical.rs`, `Comments`), for the line rules and for the runtime selections; code after it is matched. | LF `f2_…`; `lexical` `only_the_comment_at_the_start_of_a_line_is_removed` |
| U2-F3 | fixed | A rendered call has no space at `.`, `?.` and `::`. Without a syntax tree, and for names that are not calls, up to 16 lines wrapped at the dot are read as one (`lexical::joined`). | LF `f3_…`; `a_match_in_a_rendered_call_is_traced_to_the_file` |
| U2-F4 | fixed | The interpolations of an f-string are walked as code; its text stays inert. | LF `f4_…` |
| U2-F5 | fixed | Every binding form of the seven languages counts (comprehension, walrus, `with`, `except`, import, `case`, `del`, lambda and catch parameters, patterns, `++`, `select`, address taken, `out`/`ref`, destructuring and others). A name bound twice is not resolved. Reading a name does not unbind it. | LF `f5_…` (2 tests) |
| U2-F6 | fixed | `ast::MAX_SOURCE` (2 MiB) is checked on the decoded text just before parsing; over it: line rules, counted fallback. A file on disk that begins like an artefact but is none keeps the text cap (since the merge by the check of "archives": a part that was not analysed, with a warning). | `text_over_the_size_limit_is_never_parsed`, `a_text_file_that_begins_like_an_artefact_keeps_the_text_cap` |
| U2-F7 | fixed | A nested object before the size or curve no longer hides it; every size and curve in a line or call is reported, not only the first of a family. | LF `f7_…` |
| U2-F8 | fixed | A template literal without a substitution is a string, in both modes, and can be a constant. | LF `f8_…` |
| U2-F9 | fixed | Text the grammar may have misread is not trusted as inert: JSX text only in an element without errors, multi-line strings, templates and comments only without errors, C# comments and strings not across `#if`/`#else`/`#endif`. The line rules then report. | LF `f9_…` |
| U2-F10 | fixed | Numbers (`1_024`, `0x400`, `1024u32`, `1024L`, `1'024`, `1 << 10`, `02000` in Go) and strings (`@"…"`, raw, bytes, triple quotes) are read as each language has them. `4096 // 4` is 1024; a number that goes on (`4096 / n`) is no size. An RSA call whose size cannot be read gives RSA of unknown size (new `*.unsized` rules). | LF `f10_…` (2 tests); `lexical` tests |
| U2-F11 | fixed | A lone CR ends a line in source code and notebook cells (also for `aegisq:ignore`), Java `\u000a`, `\u0022` and the like are translated. Source with a NUL byte is matched by the line rules, warned about and counted as not read, so the scan is incomplete. | LF `f11_…` (2 tests); `suppressions_follow_the_lines_of_the_language`, `a_lone_carriage_return_ends_a_line_of_a_cell` |
| U2-F12 | fixed | The cap of 256 wrapper candidates is gone; the time budget and `MAX_RENDERED` bound the work, both counted. A call through a parameter, local or import of the same name is not followed, by wrappers or helpers; `self.`/`this.` calls are checked against the class. | LF `f12_…`; `no_wrapper_is_dropped_however_many_calls_pass_a_parameter_on`, `a_name_bound_again_around_the_call_is_not_the_helper` |
| U2-F13 | fixed | The text that is matched after the budget has ended is bounded (`ast::MAX_RENDERED`: 256 KiB and four times the file); past it: counted fallback. The walks over nested bindings are linear and look at the clock. Debug build, loaded machine: 80 000 nested `&mut` 1.53 s before, 0.67 s after; the r1-9 input 0.79 s before, 0.03 s after. | `calls_that_render_to_too_much_text_fall_back`, `nested_bindings_stay_in_the_budget` |
| U2-F14 | fixed | Text of C# `#region`, `#error`, `#warning` and `#pragma` is inert in both modes; `escape_sequence` in a template too; a call or property in a chain counts once, at its own line. The cap on the number of findings is U3-F7 (`binary::Session::report`, the archive work, merged). | LF `f14_…` (2 tests) |

### Archives and images

| Finding | Result | What changed | Test |
|---|---|---|---|
| U3-F1 | fixed | Tar headers are walked by our own `TarReader`: fixed texts and a byte position. No text of `tar`, `zip`, `flate2`, `object` or `serde_json` reaches a warning. A PEM text given as a member's *name* is cut from the label too (found by the differential run) | C `a_size_that_is_too_small_puts_no_key_material_in_a_warning`; `member_label` unit test |
| U3-F2 | fixed | `Gunzip` reads every gzip member (cap 200,000); zero padding is fine, other trailing data is counted | C `every_member_of_a_gzip_stream_is_read` |
| U3-F3 | fixed | Types 1 to 6 have no data, as in Go and Python; what follows is read, and the size is counted because GNU tar skips it | C `a_header_with_a_size_that_the_type_does_not_have_hides_nothing_behind_it` |
| U3-F4 | fixed | Layers of `index.json` and `manifest.json` together; a document with both lists has both followed; every other file or blob is scanned as a member; the same for a layout directory | C `what_an_image_holds_outside_its_manifest_is_read`, `a_layout_directory_is_read_whole_and_charged` |
| U3-F5 | fixed | Entries with data under a directory's name or a link's mode are read; local entries that the directory does not list are counted | C `zip_entries_that_do_not_look_like_files_are_read` |
| U3-F6 | fixed | The file is searched once, not once per section; at most 256 libraries for symbols without a version | C `an_executable_is_read_in_time_proportional_to_its_size` (before: stopped at 200 s; now under 1 s) |
| U3-F7 | fixed | At most 50,000 findings per top-level file and 200,000 per scan, in `Session::keep` and `Session::report`, which every source of findings passes (also what U2-F14 needs). The rest are counted. Overlapping zip entries are refused and counted | C `findings_are_capped_per_archive_and_overlapping_members_are_refused` |
| U3-F8 | fixed | `parse_json` gives line and column only | C `manifest_text_is_not_repeated_...` |
| U3-F9 | fixed | Unknown types are read as files; PAX sparse data is read and counted; a PAX `size` or a global sparse record stops the walk, counted; data after zero blocks is read or counted; a whiteout with content is read | C `members_of_unknown_types_...`, `pax_records_...`, `data_after_the_end_marker_...`, `a_whiteout_with_content_...` |
| U3-F10 | fixed | A zip is found by its end record (start scripts, executables); v7 tars by their checksum; binary members show in `skipped_binary`; ELF without sections is read through its program headers | C `a_jar_behind_...`, `a_tar_of_before_posix_is_read`, `binary_members_show_in_the_coverage`, `an_elf_without_section_headers_is_read_or_counted` |
| U3-F11 | fixed | PEM headers are searched in the whole class file and in binary files (a NUL byte hid a key too) | C `a_magic_or_a_nul_byte_before_a_key_does_not_hide_it` |
| U3-F12 | fixed | Members' warnings count towards the 16; the text cap holds for files that only start like an archive; layout blobs are charged; references to one constant are merged before literals are compared, and literals over 64 bytes are left out | C `warnings_about_members_...`, `the_text_cap_holds_...`, `a_layout_directory_...`, `a_class_file_is_read_in_time_...` |
| U3-F13 | fixed | The note is given only when no image with the layer shows the file | C `a_file_is_noted_as_deleted_only_when_every_image_deletes_it` |
| U3-F14 | fixed | `--image` opens regular files only; a layer path with `:` or `!` is refused; bidirectional and format characters become `?` in labels | C `an_image_that_is_a_fifo_is_refused`, `manifest_text_...` |
| U3-F15 | fixed | C19 now says the scan is incomplete. The code was made consistent: a manifest that does not match its digest is counted too (it only warned) | `aq_09_*` in `binary/oci.rs` |

### Terraform and KMS exports

| Finding | Result | What changed | Test |
|---|---|---|---|
| U4-F1 | **open** | Details withheld; see above | none |
| U4-F2 | **open** | Details withheld; see above | none |
| U4-F3 | **open** | Details withheld; see above | none |
| U4-F4 | fixed | Every name with `.tfstate` followed by the end or a separator is state, unless it ends as code | K `state_under_every_backup_name_needs_the_option` |
| U4-F5 | fixed | `.tofu`, `.tf.json` and `.tofu.json` are read; `.tfvars`, `.tfvars.json` and `terragrunt.hcl` are counted as unreadable | K `every_name_of_a_configuration_file_is_read`, `the_json_syntax_...`, `files_that_only_set_values_are_counted` |
| U4-F6 | fixed | A stream of values and wrapped objects are read; repeated fields, broken JSON with a marker, and key lists without specs are counted | K `several_outputs_...`, `an_export_that_is_read_in_part_...` |
| U4-F7 | fixed | No default from state; `attributes_flat` is read; `version` 4 and `resources` are required | K `state_never_takes_a_default_...`, `state_that_is_encrypted_...` |
| U4-F8 | fixed | Notes use `redact`, as the evidence does; a number in a name field is dropped | K `notes_repeat_no_value_that_evidence_redacts` |
| U4-F9 | fixed | vendor/README.md states the exception | none: text |
| U4-F10 | fixed, one limit | Quoted numbers, `null`, parentheses, constant templates, `dynamic` blocks, `ephemeral`, six more resource types; an unknown size is medium confidence with a note. Limit: module inputs are not followed; a call that sets `key_spec`, `customer_master_key_spec`, `rsa_bits` or `ecdsa_curve` is counted, other module calls and other providers' key resources are still silent | K `sizes_and_specs_...`, `a_module_call_...` |
| U4-F11 | fixed | Google RSA names are matched exactly, as T33 says; T33 needs no change | kms_names.rs |

### AI discovery (experimental)

| Finding | Result | What changed | Test |
|---|---|---|---|
| U5-F1 | fixed | `callsite.rs` works on character boundaries. The AI rules run guarded per file (`lib.rs::guarded_quietly`): a fault costs that file, with a warning and a counted coverage failure; the panic text, which can quote the file, is not printed | `u5_f1_non_ascii_text_never_panics`, `u5_f1_a_panic_is_caught_and_the_next_call_works`, `ai_unread.rs::text_that_is_not_ascii_does_not_end_the_scan` |
| U5-F2 | fixed | The route comes only from a base URL argument of the call itself, at its own depth, that is one whole plain literal or a constant bound once. Concatenation, escapes, conditions, spreads, a second base URL and rebinding give `unresolved` | `u5_f2_only_the_calls_own_whole_literal_is_its_route`, `u5_f2_a_rebound_constant_is_unresolved` |
| U5-F3 | fixed | As U1-F1: API key prefixes and base64url in every excerpt. By the shared output rules (`aegisq_core::untrusted`), before this branch. Loose end done: one list of AI key prefixes (`untrusted::ai_keys`) feeds the credential patterns and the masking. Two gaps found by the new test and fixed: a key after more than eight `/` or `+` in one run, and a key with prefix `r8_` or `npm_` directly after a backslash, were not masked. | the two tests of U1-F1. `what_a_pattern_recognises_is_masked_in_every_output`, `a_key_deep_in_a_path_or_after_a_backslash_is_masked`. |
| U5-F4 | fixed | `env` and header names are kept only when well formed and free of a known key; server names are masked, and a URL as a name is dropped; a host that holds a key is refused (`endpoint.rs::normalise`). Each has a fixed note. The key itself is still reported as a credential | `u5_f4_*` in `mcp.rs` and `endpoint.rs`, `ai_unread.rs::names_paths_and_values_of_an_mcp_file_reach_no_output` |
| U5-F5 | fixed | Bare values are never read in a file that is an MCP configuration, whether a server was found or not, nor in broken JSON naming servers, nor in YAML or TOML naming `mcpServers`/`mcp_servers` | `u5_f5_*` in `mcp.rs` and `mod.rs` |
| U5-F6 | fixed | Tolerant reader: duplicate keys are all read, a wrong type is skipped, byte order mark, escaped keys and `httpUrl` are read. A file that names MCP servers and cannot be read gives a warning, and every AI warning now counts the file as unread, so the scan is incomplete | `u5_f6_*`, `ai_unread.rs::an_mcp_file_is_read_or_the_scan_is_incomplete` |
| U5-F7 | fixed | `.claude.json` has its own layout (`projects`) in a scanned tree too. A per-user file is left to the tree scan only when the walk really read it (before: whenever it lay below the root, so an excluded one was read by nobody). Per-user warnings count as unread files | `u5_f7_claude_code_projects_are_read_in_the_tree`, `ai_unread.rs::a_scan_of_the_home_directory_loses_no_server`, `an_unread_user_configuration_makes_the_scan_incomplete` |
| U5-F8 | fixed | A package is recorded only when it is one registry name; pinned and a versioned purl only with one exact version. Aliases, repositories, URLs and other forms: not pinned, with a note. Each package of `-p`/`--with` is an asset of its own | `u5_f8_*` |
| U5-F9 | fixed | A local path, `file:` spec or archive is never recorded as a package; a fixed note says that it is local | `u5_f8_only_a_registry_name_is_a_package`, `ai_unread.rs::names_paths_and_values_of_an_mcp_file_reach_no_output` |
| U5-F10 | fixed | One pass builds the line index. On a generated file (256 servers with 64 env and 64 header names each), debug builds on the loaded machine: 9.9 s before, 1.1 s after | `u5_f10_line_lookup_is_linear` |
| U5-F11 | fixed | Every client is reported: several per line, over 1,000 per file, on long lines. The shared cap of the session applies, with its own warning | `u5_f11_no_client_is_dropped`, `lines_without_analysis_hide_no_client` |
| U5-F12 | fixed | A positional argument that may carry the URL is read or gives `unresolved` | `u5_f2_only_the_calls_own_whole_literal_is_its_route` (`ollama.Client(evil)`, `ollama.Client("GW")`) |
| U5-F13 | fixed, though none was required | Per-user files are opened component by component below a directory handle, without following links, so a swapped parent is refused at the open | `u5_f13_a_parent_swapped_for_a_link_is_refused_at_the_open` |
| U5-F14 | fixed | Each address of a server is an asset. A launcher given by its path, or another package index (flag or `env`), leaves the package without registry, purl and pin, with a note | `u5_f14_*`, `rules_ai.rs::an_approval_needs_the_thing_that_was_approved` |

### Probe

| Finding | Result | What changed | Test |
|---|---|---|---|
| U6-F1 | fixed | Each group and TLS 1.2 is accepted, refused (only by an alert that says so) or not determined, with the reason in a warning and on the summary. What is not determined counts as classical, so there is no "No action". TLS 1.2 is asked with a fixed ClientHello that also offers static RSA, DHE and CBC suites (`tls12.rs`, ServerHello only). A failed PQ-capable client is a warning. Sibling: an undetermined TLS 1.0/1.1 counts as classical too | H `a_group_without_an_answer_...`, `a_refused_group_...` (control), `tls_1_2_with_static_rsa_is_accepted`, `an_undetermined_tls_1_2_...`, `an_undetermined_tls_1_0_...`, `a_failed_pq_capable_client_...`, two `an_openssl_server_...` |
| U6-F2 | fixed | as U1-F5. Core and the report writers were already cleaned by 68b627f. Here: warnings, contact details, evidence, notes, offered names, certificate names and refused requests go through `aegisq_core::untrusted`; so do the audit log's `user` and lines. No second copy of the rules. | as U1-F5; no test against a live server. H `a_hostile_certificate_name_is_cleaned`, `hostile_plaintext_replies_are_cleaned`, `a_hostile_ssh_banner_...`; C `hostile_server_text_is_clean_in_every_output`. |
| U6-F3 | fixed | The clock starts before the name is resolved; the lookup runs on a helper thread and is given up at the budget. At most 64 lookups may be left waiting; after that a target fails without a new one | H `a_name_lookup_that_hangs_ends_with_the_budget` (before: 30.0 s, the length of the test's hang), `lookups_without_an_answer_are_limited` |
| U6-F4 | fixed | SOCKS and STARTTLS exchanges run over a stream that sets each read and write to what is left of the budget | H `slow_plaintext_exchanges_end_with_the_budget`, `a_target_cut_short_by_the_budget_reports_nothing` |
| U6-F5 | fixed | `protocols::scan_ssh_offer` takes parsed lists; the probe uses it. `protocols::scan_ssh_offer` classifies the parsed list; nothing changed here for it. | probe/src/lib.rs `a_name_from_the_peer_is_not_read_as_configuration`. the existing tests of `protocols.rs`. |
| U6-F6 | fixed | The chain is recorded when the handshake fails after it, and reported with the note that no handshake was completed, so nothing shows that the server holds the key. The outcome stays `failed` | H `a_certificate_the_library_refuses_is_reported` |
| U6-F7 | fixed | `one_host` checks hosts, pins and DNS answers after `to_canonical()`: unspecified, multicast and broadcast are refused | H `a_dns_answer_that_names_no_host_is_not_contacted`; unit tests in `allow.rs` |
| U6-F8 | fixed | No load error repeats a value of the file, also not in the text of the TOML library, and also not a number | `allow.rs` `no_error_repeats_a_value_of_the_file`; C `an_error_in_the_allow_list_does_not_repeat_its_values` |
| U6-F9 | fixed | `mask.rs` hides the user name, the password and every part of them of 8 characters or more, in any letter case, in all text from a server or proxy. Classification sees the original text, so nothing is hidden from it | H `echoed_proxy_credentials_reach_no_output`; unit tests in `mask.rs` |
| U6-F10 | fixed (test only) | The code was right. The test uses certificate A with key B, for TLS 1.2 and 1.3. Mutation run: with either signature check replaced by an accept, it fails | H `a_server_without_the_certificates_key_completes_no_handshake` |
| U6-F11 | fixed | Bidirectional characters: see F2. An SSH key exchange name with a word that no known method has is unknown and not post-quantum. One `unrecognized_name` warning alert before a ServerHello is read past. The summary always says that the certificate was not validated | H `a_look_alike_hybrid_name_is_not_a_hybrid`, `the_summary_says_...`; `protocols.rs` `a_look_alike_of_a_hybrid_kex_name_is_unknown`; `legacy.rs` `a_server_name_warning_...` |

### Vectors, diff and CBOM reader

| Finding | Result | What changed | Test |
|---|---|---|---|
| U78-F1 | fixed | `diff --fail-on-new` exits 1 when the later input is from an incomplete scan, unless `--allow-incomplete`. A CBOM carries the coverage verdict too. An input that does not say is gated on its findings, with a note. Red: exit 0 | CLI `report_gates::a_diff_gate_does_not_pass_on_an_incomplete_scan`, `a_report_without_coverage_is_named_and_still_gated_on_its_findings`, `cbom_in::coverage_travels_in_the_cbom` |
| U78-F2 | fixed | When a suppression takes the place of an active finding of the same kind, the surplus is reported as new. Red: exit 0 | `diff::suppressing_an_old_finding_does_not_hide_a_new_one`, CLI `a_new_finding_is_not_hidden_by_suppressing_an_old_one` |
| U78-F3 | fixed | A private-key component without an occurrence is a finding without a place. Asset types and material types CycloneDX 1.6 does not define are refused. Every asset left out is named, also in a CBOM with AegisQ identities | `cbom_in::a_private_key_without_an_occurrence_is_a_finding`, `kinds_that_cyclonedx_does_not_define_are_refused`, `an_asset_without_identity_is_named_in_a_cbom_that_has_them` |
| U78-F4 | fixed | A component gets the worst of name, OID, primitive and `aegisq:quantumStatus`; a contradiction or a dangling reference is at best `unknown`; protocols take the worst of what they refer to | `the_worst_of_what_a_component_says_is_its_status`, `references_count_and_a_dangling_one_is_unknown` |
| U78-F5 | fixed | Objects, values and findings are counted before they are held (500,000 / 4,000,000 / 200,000, 128 MiB of text); over the limit is exit 2 | `parts_and_occurrences_are_bounded`, CLI `a_cbom_with_too_many_parts_is_refused` |
| U78-F6 | fixed | The manifest decides which sets there are; a missing, emptied or altered one is exit 2. Without a manifest every `*.json` left out is named. Red: exit 0 | `acvp_input::every_set_the_manifest_lists_must_be_there`, `a_json_file_left_out_is_named`, CLI `a_vector_set_never_drops_out_unseen` |
| U78-F7 | fixed | `VectorSet::check` refuses a preHash group or case without its `hashAlg`, and an encapDecap group without a known `function`. The runners refuse them again | `a_group_that_does_not_say_what_it_tests_is_refused` |
| U78-F8 | fixed | `diff` text and Markdown, `bench` text and JSON, and what an external provider sends go through `aegisq_core::untrusted`. No second copy | `diff::hostile_text_stays_text`, CLI `a_hostile_file_name_stays_text_in_a_diff`, `text_from_a_vector_file_cannot_forge_report_lines` |
| U78-F9 | fixed | Parse errors of a CBOM or report give the place and the expected type, never the value | `json_in::an_error_never_quotes_the_document`, `cbom_in::errors_do_not_quote_what_stands_in_the_wrong_place` |
| U78-F10 | fixed | A provider named by the user that ran no test is exit 2 (the report is still written). A built-in one that is only in the default list gives a warning | CLI `a_named_provider_that_ran_nothing_is_an_error`, `a_helper_that_supports_nothing_is_an_error` |
| U78-F11 | fixed | Best-effort identities hash length-prefixed fields with SHA-256; names are cut before use. Sibling found: a finding whose status got worse at the same priority read as unchanged; it is now "worsened" | `best_effort_identities_do_not_run_into_each_other`, `diff::a_worse_status_at_the_same_priority_is_worse` |
| U78-F12 | documented | PROVIDER_PROTOCOL.md says that the environment is inherited, that there is no limit for the whole run and that child processes may outlive it, and what to do. No allow-list of variables: a helper needs an unknown set (PATH, LD_LIBRARY_PATH, GODEBUG, ...), the program already runs with the user's rights, and a list that breaks helpers would be switched off | none |

### Provider helpers

| Finding | Result | What changed | Test |
|---|---|---|---|
| EXT-F1 | fixed | `VectorSet::check` refuses a preHash group or case without its `hashAlg`, and an encapDecap group without a known `function`. The runners refuse them again | `a_group_that_does_not_say_what_it_tests_is_refused` |
| EXT-F2 | fixed | The manifest decides which sets there are; a missing, emptied or altered one is exit 2. Without a manifest every `*.json` left out is named. Red: exit 0 | `acvp_input::every_set_the_manifest_lists_must_be_there`, `a_json_file_left_out_is_named`, CLI `a_vector_set_never_drops_out_unseen` |
| EXT-F3 | **open** | Details withheld; see above | none |
| EXT-F4 | fixed | The range of an ML-DSA signing key is checked before the call, and a panic in a provider is a failed case. Red: exit 101 without a report | `negative_controls::an_ml_dsa_signing_key_with_a_value_out_of_range_is_refused`, `a_panic_in_a_provider_is_a_failed_case`, `corrupted_values_of_the_right_length_are_results_not_panics` |
| EXT-F5 | fixed | `VectorSet::check` refuses a preHash group or case without its `hashAlg`, and an encapDecap group without a known `function`. The runners refuse them again | `a_group_that_does_not_say_what_it_tests_is_refused` |
| EXT-F6 | fixed | The libcrux helper names the backend that runs | its own 6 tests |
| EXT-F7 | fixed | The harness build removes the old program first and refuses an OpenSSL that is not the pinned one, unless `--unpinned` | xtask `a_prefix_that_is_not_the_pinned_build_needs_a_flag` |
| EXT-F8 | fixed | `diff` text and Markdown, `bench` text and JSON, and what an external provider sends go through `aegisq_core::untrusted`. No second copy | `diff::hostile_text_stays_text`, CLI `a_hostile_file_name_stays_text_in_a_diff`, `text_from_a_vector_file_cannot_forge_report_lines` |
| EXT-F9 | fixed | The Go helper's reasons are limits of the helper, not of Go | text only |

### Policy rules

| Finding | Result | What changed | Test |
|---|---|---|---|
| U9-F1 | fixed | `policy check` exits 1 for an incomplete scan, unless `--allow-incomplete`; `passed` stays false and the verdict is INCONCLUSIVE in either case | CLI `a_policy_check_does_not_pass_on_an_incomplete_scan`, `rules::an_incomplete_report_never_passes_and_scanned_scopes_are_named` |
| U9-F2 | fixed | Reports say where their `aegisq.toml` came from (`policy_origin`). With `--policy-sha256`, rules with `scope` are refused (exit 2) when it is the scanned tree, unless `--trust-scanned-scopes`; without a pin there is a warning. A link into the tree, and a path that cannot be resolved, count as the tree. Red: exit 0 | CLI `a_pinned_rule_file_is_not_evaluated_with_scopes_of_the_scanned_tree` |
| U9-F3 | fixed | 256 scopes, 4096 patterns, 131,072 characters of patterns; the scope of a path is looked up once. Worst allowed file: 2,000 files in 0.5 to 0.7 s, against 0.5 s without it (debug build). Sibling: the CDF of the CRQC date was searched linearly for each finding | `config::the_number_and_the_size_of_scopes_are_bounded`, CLI `a_planted_aegisq_toml_is_bounded_and_not_quoted` |
| U9-F4 | fixed | Entries share the text of their rule; 500,000 entries and 256 MiB of text at most, over that exit 2 | `rules::too_many_entries_are_an_error_not_an_abort` |
| U9-F5 | fixed | Errors about `aegisq.toml` give the line and scrubbed text only; scope names are at most 256 characters and shown cleaned | `config::errors_quote_neither_the_file_nor_a_glob_nor_control_characters` |
| U9-F6 | fixed | Empty patterns and patterns that end in `/` are refused. Rules that matched nothing are listed in every format, with a hint. POLICY.md says that `*` and `?` cross `/` | `a_scope_that_can_match_nothing_is_refused`, `rules::a_rule_that_matches_nothing_is_not_silent`, CLI `rules_that_matched_nothing_are_listed` |
| U9-F7 | fixed | Markdown, SARIF and JSON of `policy check` go through the shared rules | CLI `a_hostile_file_name_stays_text_in_a_policy_check` |

### Signed reports (G-CRYPTO, experimental)

| Finding | Result | What changed | Test |
|---|---|---|---|
| C2-F1 | fixed | A quote inside the principals is an error (exit 2). Red: exit 0, `ssh-keygen` refuses | `attest::allowed_signers_parsing_is_bounded_and_strict`; corpus `regression-option-in-principal` |
| C2-F2 | fixed | One JSON reader: repeated keys at any depth and in any spelling, arrays for objects and trailing data are refused; one subject with one `sha256` digest; exactly the v0 predicate, recomputed from the report; unknown fields of the statement layer ignored and never shown. Red: exit 0 | `a_statement_has_one_reading_and_fits_the_report`, CLI `a_validly_signed_statement_with_two_readings_or_an_envelope_is_refused`; corpus `regression-two-digests`, `regression-escaped-key` |
| C2-F3 | fixed | `verify` needs `--signer`; one line must hold key, namespace and principal; exact comparison. Another signer is exit 1, a value that is no single principal exit 2 | `one_entry_must_hold_the_key_and_the_principal`, CLI `verify_accepts_the_named_signer_and_no_other` |
| C2-F4 | fixed | `diff --require-signed` needs `--signer`, or both `--before-signer` and `--after-signer`; the later input must declare a later instant and the same non-empty subject. `--allow-unordered` and `--allow-subject-change` give a warning. Signer, time and subject of both are printed on stderr. Red: exit 0 for reversed and cross-subject pairs | CLI `a_signed_diff_needs_the_right_signers_in_order_about_one_subject` |
| C2-F5 | fixed | Names in `namespaces` are not trimmed; white space in one is an error. Red: exit 0 | `allowed_signers_parsing_is_bounded_and_strict`; corpus `regression-namespace-space` |
| C2-F6 | fixed | Fields end at space and tab only. A byte-order mark, other white space, invisible characters and a backslash before the key are errors | same test |
| C2-F7 | fixed | Only the named principal is compared, and nothing is collected; 64 principals to a line at most | same test (the cap; I did not time the reviewers' file) |
| C2-F8 | fixed | The signature file must start with the armour and LF or CRLF; a filled `reserved` field is refused | `a_signature_file_is_the_armour_from_its_first_byte` |
| C2-F9 | fixed | Paths in messages are on one line without control characters, in every command (`shown_path` in `cmd/mod.rs`); names come last on the `verified:` line | CLI `a_file_name_cannot_forge_a_result` |
| C2-F10 | fixed | `verify --statement` refuses a DSSE envelope and says why; `attest --format dsse` still writes one. Red: exit 0 | `a_dsse_envelope_is_written_but_not_verified`, the CLI test of F2 |
| C2-F11 | fixed | A principal that is empty, longer than 256 characters, a pattern, or holds white space is an error. Red: a pattern gave exit 0 | `allowed_signers_parsing_is_bounded_and_strict` |
| C2-F12 | fixed | A private key as report or statement is exit 2; siblings: `attest`'s report and policy, and the inputs of a signed diff. Judged by the first line, because a report may quote a header. PGP and PuTTY keys too | CLI `private_keys_are_refused_unread` |
| C2-F13 | fixed | Ed25519 keys of small order are refused with `ed25519-dalek`'s `is_weak`. This is stricter than OpenSSH 9.6 | `weak_ed25519_keys_are_refused` |

### Data-policy engine (experimental)

| Finding | Result | What changed | Test |
|---|---|---|---|
| U10-F1 | fixed | `engine.rs` `take_target`/`judge`: the target is asked at every class of the range, for the whole request, under both layers; any deny or reroute there denies; the obligations of every class and of the original destination are united. Same in the resolver's reference model (`rerouted`). A second model, written from the spec text, is in `data_floor.rs` | `data_floor.rs` `f1_*` (3), `reroutes_and_raises_never_loosen_on_generated_policies` |
| U10-F2 | fixed | the org floor (every request is decided under the org's own policy and under the effective policy, and the stricter decision stands): the org's own deny stands beside the merged rules, also after `transform` mode | `f2_a_project_never_turns_an_org_deny_into_a_transform` (all reviewer forms, each with a control) |
| U10-F3 | fixed | the org floor: the org decides with its own bindings, so a project cannot bring data into the reach of an org waiver | `f3_a_project_never_brings_data_into_an_org_waivers_reach` |
| U10-F4 | fixed | the org floor: the org's class range is not changed by a project's raise | `f4_raising_a_class_never_loosens_a_request_of_two_parts` |
| U10-F5 | fixed | the org floor: the org's mode for a hidden destination still applies | `f5_a_hidden_destination_keeps_the_orgs_stricter_mode` |
| U10-F6 | fixed | the org floor: the obligations of both layers are united; reroutes to different targets deny | `f6_raising_a_class_never_narrows_a_redaction_or_moves_a_reroute` |
| U10-F7 | fixed | the org floor: the org's limits are judged on the org's own categories | `f7_adding_a_category_never_takes_data_out_of_a_limit` |
| U10-F8 | fixed | the org floor, and the claim that the search is exact is withdrawn (THREAT_MODEL T40) | `f8_a_deny_from_two_conflicting_reroutes_is_kept` |
| U10-F9 | fixed | `engine.rs`: the alternative of `transform` mode is offered only when every matching transform and reroute flow qualifies | `f9_every_matching_transform_flow_must_offer_the_alternative` |
| U10-F10 | fixed | `replay.rs`: a change is a tightening only when no outcome, `would_be`, obligation or target got weaker | `data_engine.rs` `f10_a_change_that_loses_a_protection_is_not_a_tightening` |
| U10-F11 | fixed | `format.rs`, `fixture.rs`: errors are fixed texts by kind with position or validated id; input with quotes or backticks, case ids and keys are not repeated | `data_policy_errors.rs` `f11_*` (2), `data_engine.rs` `f11_a_fixture_error_repeats_no_part_of_a_value_with_quotes_in_it`, `r3_9_*` |
| U10-F12 | fixed | the message is cut to a bound before it is cleaned, and cleaned in one pass | `data_policy_errors.rs` `f12_a_long_message_is_scrubbed_in_linear_time` |
| U10-F13 | fixed | PGP private-key headers, `npm_`, `ya29.`, Azure account keys, `hvs.` and quoted passwords are refused, in values, keys and comments. Samples are put together at run time | `data_engine.rs` `f13_*` |
| U10-F14 | fixed | globs are compiled once at parse; at most 4,096 distinct patterns a policy; the resolver's glob comparisons count towards the step limit | `data_engine.rs` `f14_many_globs_and_parts_*`, `data_policy_errors.rs` `f14_*`, `data_resolve.rs` `f14_*` |
| U10-F15 | fixed | `waivers.max_days` refused at parse for inline waivers; endpoints and hosts with a second spelling refused (`..`, `.`, empty segments, leading-zero ports, numeric hosts that are not an IPv4 address, IPv6 not in RFC 5952 form) | `data_policy_errors.rs` `f15_*` (2) |
| U10-F16 | fixed | an asserted label or a taint adds restrictions and lifts none; a destination waiver that decides is recorded; `effective_class` is the highest class any part is left at; coverage keys carry the kind | `data_floor.rs` `f16_*` (2), `data_engine.rs` `f16_coverage_keeps_a_flow_and_a_limit_of_one_id_apart` |

### Mutation testing

| Finding | Result | What changed | Test |
|---|---|---|---|
| MUT-F1 | fixed | the entry (`>` to `>=` in `changes`) and the other non-equivalent one (`Checker::step`) are killed by tests and dropped; MUTATION_TESTING says so | `resolve.rs` `a_default_class_the_project_only_restates_is_no_change`, `the_step_limit_is_the_last_number_allowed` |
| MUT-F2 | fixed | entries name line and column and match one mutant only; duplicates and entries without a place are errors; an unlisted survivor whose mutation is listed elsewhere names that place; an entry the source has moved away from fails a unit test and stops a run before it starts | `xtask/src/mutants.rs` tests (6) |
| MUT-F3 | fixed | every entry has its place (same change) | `the_survivors_list_parses_and_every_entry_stands_in_the_source` |

### P0a designs: findings of the design check

| Finding | Result | What changed | Test |
|---|---|---|---|
| P0A-F1 | text revised | VL 1.3.2 version record lists revoked versions; 1.6.1 cache entry carries the generation read before the fetch | AT-07 |
| P0A-F2 | text revised | ARCH 4.5, 9, POLICY 9.2: maximum age `T_kill` of the kill-switch state, then all traffic stops | AT-24 |
| P0A-F3 | text revised | ARCH 4.4: confirmed taint writes, rule after an unclean failover or restore | AT-24 |
| P0A-F4 | text revised | ARCH 4.5, 6: shared atomic counters, one `jti` record per deployment; TM P124 | AT-24 |
| P0A-F5 | text revised | ARCH 4.4, POLICY 8: `declassify` is a compare-and-set on the taint version | AT-24 |
| P0A-F6 | text revised | VL 2.5.2: number and body reserved durably before signing; a second body is never sent to the KMS | AT-09 |
| P0A-F7 | text revised | VL 2.5.2, 2.5.3: reconciliation with the anchors at start, `Halted` state; TM P126 | AT-26 |
| P0A-F8 | text revised | VL 1.3.2: a signature alone is no longer an alternative; freshness value outside the restored store; TM P127 | AT-12 |
| P0A-F9 | text revised | VL 1.10.1, 2.3: a wrapped epoch key is not reported as erased while its wrapping key lives | AT-14 |
| P0A-F10 | text revised | VL 2.2.1: acknowledgement outside the replica, orphaned streams closed by an authorised successor | AT-08 |
| P0A-F11 | text revised | VL 2.8: signed retention history, longest period in force counts | AT-27 |
| P0A-F12 | text revised | VL 1.8, 1.8.2: E1 with exactly one recipient | AT-22 |
| P0A-F13 | text revised | VL 1.8.1: signed transitions, rewrap state machine with failure states | AT-16 |
| P0A-F14 | text revised | ARCH 11.5: server-side settings, no tickets, no stored sessions, no early data | AT-03 |
| P0A-F15 | text revised | DLP 3.5, 3.6: result of a detector hit and of an error in step 6 | AT-05 |
| P0A-F16 | text revised | Negative controls of AT-02, AT-06, AT-11 can now fail | AT-02, AT-06, AT-11 |
| P0A-F17 | text revised | VL 1.3.1 rule 7: 16-octet tag, stated in the object and checked | AT-13, vectors |
| P0A-F18 | text revised | VL 1.7: symmetric wrapping keys only; vendors without a context bind inside the content | AT-28 |
| P0A-F19 | text revised | VL 2.5.2, 2.5.4: signer sets time, key and algorithm fields; evidence time decides the validity window | AT-09, AT-10 |
| P0A-F20 | **open** | The gap is now stated (VL 1.8, TM P130) with options KC1 to KC3 and what each needs. No mechanism chosen: a reviewed choice is needed, and inventing one was forbidden | none until chosen |
| P0A-F21 | text revised | VL 1.8.1: recipient policy is an object of its own with its own signer, not the publisher | AT-11 |
| P0A-F22 | text revised | VL 2.8.1: recoverable blocks: key per block, associated data, states | AT-28 |
| P0A-F23 | text revised | VL 2.5.4: evidence renewed before its algorithm weakens (RFC 4998 1.1) | text; checked in W1-21 |
| P0A-F24 | text revised | VL 1.3.1 rule 3: one message per key, within the invocation budget and IV construction of the library | AT-13 |
| P0A-F25 | text revised | VL 1.8.1: export consumer without a freshness input reports `not checked` | AT-28 |
| P0A-F26 | text revised | VL 2.4: exact hash input, six domain tags | AT-20, vectors |
| P0A-F27 | text revised | VL 1.8: RFC 9709 downgrade: EnvelopedData refused; TM P131 | AT-28 |
| P0A-F28 | text revised | VL 1.10.2: `deletion failed`, `state unknown` | AT-14 |
| P0A-F29 | text revised | DLP 2.2.2: an issued surrogate that returns is an echo, not a collision | AT-19 |
| P0A-F30 | text revised | DLP 2.2.1: alphabet without bias, failure of the random source mints nothing | AT-19 |
| P0A-F31 | text revised | VL 1.11: one report-data formula | AT-23 |
| P0A-F32 | text revised | ARCH 11.8: failure transitions from `InUse`, a connection in doubt never returns; TM P129 | AT-29 |
| P0A-F33 | text revised | PLAN_2.0.md follows the revised designs (66ebf1f) | none: text |
| P0A-F34 | text revised | VL 2.3: tags over short lists reveal values by frequency | text |
| P0A-F35 | text revised | VL 2.2, 2.3: identity-tag MACs precede the intent | text |
| P0A-F36 | text revised | Vectors, rule 2: equal bytes only for determined outputs, otherwise cross-open and cross-verify | text |
| P0A-F37 | text revised | VL 2.2.1: maximum age, abort before closing, `late-outcome`, one intent per attempt | AT-08 |
| P0A-F38 | text revised | ARCH 11.6 is the only in-flight rule; VL refers to it | AT-07 |
| P0A-F39 | text revised | DLP 2.2.5, 2.2.6: more events end an authorization; tool arguments follow the pipeline | AT-04 |
| P0A-F40 | text revised | VL 2.7.1: result class for the start; eight classes | AT-27 |
| P0A-F41 | text revised | POLICY 5.2: drift of the TLS identity is never relaxed | AT-01 |
| P0A-F42 | text revised | Counts, status of the SP 800-38D revision, anchor coverage | text |
| P0A-F43 | fixed | the engine allowed `redact` and `drop-field` to lower `restricted` when the class listed them. Now no transform does, in the engine and both models. **Decision 6 of the design is still the owner's** The texts say the same (POLICY 5.3, DLP 2.3). | AT-18; `data_floor.rs` `f43_no_transform_declassifies_restricted_data` |
| P0A-F44 | text revised | ARCH 11.2: one constructor or a reviewed exception for every client library, source checks over all features and targets; TM P128 | AT-01 |
| P0A-F45 | text revised | ARCH 5.1: request limits; TM P125 | AT-25 |

### P0a designs: findings of the second reader

| Finding | Result | What changed | Test |
|---|---|---|---|
| s1-1 | text revised | as F43 | AT-18 |
| s1-2 | text revised | as F44 | AT-01 |
| s1-3 | text revised | as F6, F7 | AT-09, AT-26 |
| s1-4 | text revised | as F8 | AT-12 |
| s1-5 | text revised | as F45 | AT-25 |
| s1-6 | text revised | as F32 | AT-29 |
| s1-7 | text revised | DLP 7.4: memory reserved at admission, per principal and replica | AT-05, AT-25 |
| s1-8 | text revised | as F37 | AT-08 |
| s1-9 | text revised | as F38 | AT-07 |
| s1-10 | text revised | ARCH 11.2: an expired CRL is an error on every profile | AT-01 |
| s1-11 | text revised | ARCH 11.6: new CRL, end of certificate and maximum age retire pooled connections | AT-29 |
| s1-12 | text revised | ARCH 7, 9, POLICY 4.4, 7.1: credentials denied in every mode; the parser refusal is marked as not built | AT-18 |
| s1-13 | text revised | DLP 2.2.5, 2.2.6: destination in the binding set, one state after a kill switch | AT-04 |
| s1-14 | text revised | as F39 | AT-04 |
| s1-15 | text revised | as F1, with an exit from `stale` | AT-07 |
| s1-16 | text revised | TM P124 to P131, G75 to G83, section "Owner role and phase" from P94 and G51 on | `every_recent_row_and_gap_has_an_owner_role_and_a_phase`, `a_row_without_an_owner_is_found` |
| s1-17 | text revised | as F33 | none: text |
