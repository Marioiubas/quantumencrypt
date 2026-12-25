# The author's answer to the review of 2026-12-24

Written 2026-12-24 by the implementing agent, after the owner approved fixing everything this review found, the G-CRYPTO files included. **This is not a review.** "Fixed" means that the author changed the code or the text and, where a test is named, that the test passes. Whether a finding is really closed is for the next reviewer to say, who must not be the author. The reports of the review are unchanged: start at [SUMMARY.md](SUMMARY.md).

Every changed file has a new hash. The 20 approvals of this review hold only for files that are byte for byte the same in the fifth candidate; [../../../CANDIDATE.md](../../../CANDIDATE.md) says which are not.

## Open

- **U4-F1, U4-F2, U4-F3, EXT-F3 and U2b-4 are not fixed here.** They also concern published software of others, so their details stay out of this repository until the owner decides about telling the maintainers. Until then a small crafted `.tf` file can keep a scan busy, and a crafted source file can end it. The memory of the C parsers for source files is not limited by AegisQ either: scan code that you do not trust under a memory limit (docs/PERFORMANCE.md). A scan that ends this way has an error status, never a clean result.
- **P0A-F20 (key commitment, C3)** and **how a tool definition is serialised before it is pinned** (P0A-r1-12, under P0Ab-15) need a choice by a cryptographic reviewer. The answer of 2026-12-23 called the first one C5; it is C3.
- **The sentence for `aibom.md` is not applied.** The owner accepted that document, and it stays byte-identical until the owner says otherwise.
- **U1b-6 has a measured rest:** some short random strings that nothing marks as a secret are still shown. The shares are in the row below and in the comment of `untrusted.rs`.
- **File names, directory names and names of archive members are not masked** (U1b-13, U5b-8): a finding must name its place.
- **`#if false` in C# is scanned** (U2b-11): which branch is compiled is not known from the file.
- **U3b-5: a file that packs better than 100:1 over all its levels is incomplete now**, and so are the example JAR and image, because of the invented key store in them.
- **The corpus gate fails**, as in the third candidate: two labels say Ed25519 where the source says `EdDSA`. The author changed neither the labels nor the baseline. (The owner approved a new baseline on 2026-12-25; the labels are unchanged and the gate passes.)
- **The mutation run was not repeated** on the changed engine and resolver, and check E-7 was not run at its full bound.
- **Exit codes changed** for `policy check`, `policy test`, `probe --fail-on`, `diff` and output that cannot be written (101 is now 2). docs/STABILITY.md lists them as exceptions; the owner approved them on 2026-12-25.
- **C2b-2 and C2b-3: a gate is safe only if it says which report it wants.** `diff --require-signed` without `--after-sha256` or `--subject` is accepted, and the output names what is not shown. To refuse it would be stricter and is the owner's choice.
- **A chosen file name can still make a CBOM unreadable:** two findings with one fingerprint are refused (exit 2). The JSON report of the same tree is compared correctly.

## Found by the author while merging

- **One global PAX header could cost gigabytes.** Its name was copied for each member of a tar: 64 KiB before 99,000 empty members took 80 seconds and 5.9 GB. The names are bounded to 16 MiB per tar now (0.14 seconds, 67 MB). The change for U3b-4 had brought this in; it was never in a pinned candidate. Test: `the_names_of_a_global_pax_header_are_bounded_over_all_members` in `hidden_content.rs`, which fails without the bound.
- **The CNSA pack missed six names** that the other changes had brought in (`ChaCha8`, `ChaCha12`, hybrids without a stated size, `PBE-SHA-256`). Test: `the_cnsa_pack_matches_every_known_name_it_does_not_name_as_passing`.
- **`--kms-export` lost keys behind a NUL byte** that a plain scan of the same file reported. Both said that the scan was incomplete. Fuzzing found it. Test: `other_encodings_and_json_lines_are_read` in `cli_json.rs`, and a new input in the fuzz corpus.
- **Three kinds of file took a time that grew with the square of their size.** They are older than this candidate, and no review found them; a search for slow inputs did. A test for each reads a long input within a limit:
  - A megabyte of quotes in a row in Python, C#, Java or Kotlin source: over 25 seconds before, at most 1.3 now. `long_runs_of_quotes_are_read_in_linear_time` in `lexical.rs`.
  - A long line of names of API keys in YAML or INI, with `--ai`: over 25 seconds for a megabyte before, 0.3 now. The class of a value without quotes is read from its first 256 characters. `a_long_line_of_names_is_read_in_linear_time` in `credentials.rs`.
  - Thousands of findings on one long line with an `aegisq:ignore`: 51 seconds for 400 KB before. The line is read once now. `many_findings_on_a_long_line_are_marked_in_linear_time` in `suppress.rs`.

## Reading the tables

- Eight agents wrote the fixes, each in its own area, and the lead merged them. None of them reviewed anything.
- Where a row does not say how the new test behaved on the old code, the failure was shown by the reviewers and not again by the author.
- For the designs, PA is privacy-architecture.md, DP data-policy.md, PD pseudonymization-dlp.md, VL vault-and-ledger.md and TM privacy-threat-model.md. AT-nn are *planned* tests in P0A_ADVERSARIAL_TEST_PLAN.md: the code they are for does not exist.

## Findings

### Algorithm names, classification and server configuration (G-CRYPTO in part)

| Finding | Result | What changed | Test |
|---|---|---|---|
| C1b-1 | fixed | `protocols/lexer.rs` is new: one linear reader each for nginx, Apache httpd and `key = value` files. nginx text is split at `;`, `{` and `}`, with quotes, escapes, `${...}` and comments. A stray quote or a missing `;` costs at most that directive. The excerpt of a directive in the middle of a line begins at the directive | `nginx_blocks_on_one_line`, `nginx_syntax` |
| C1b-2 | fixed | Values run over lines (nginx), over lines that end in `\` (Apache, OpenSSL), also with CRLF. Each algorithm gets the line its name is on; a protocol finding has the line of the directive | `values_over_several_lines`, `a_value_knows_its_lines`, `apache_syntax`, `ini_syntax` |
| C1b-3 | fixed | `sshd_config.d`, `ssh_config.d` and `.ssh/config` choose SSH by the path, in archives too. A file of any name with an SSH-only keyword (`KexAlgorithms`, `MACs`, `Ciphers x`) is read as SSH as well, because `Include` can name any file. Siblings: nginx/Apache `sites-enabled` and `sites-available`, and the `.config` files of RHEL's crypto-policies, were not read at all | `the_directory_chooses_the_dialect`, `files_of_an_ssh_directory_are_read_as_ssh` |
| C1b-4 | fixed | RSA in a cipher suite without (EC)DHE or another key agreement in the same suite is key establishment (RFC 5246 7.4.7.1), also `kRSA`, `RSA-PSK` and the Java `SSL_RSA_...` names. Sibling: `rsa2048-sha256` and `rsa1024-sha1` in `KexAlgorithms` (RFC 4432) were authentication, and beside a hybrid the list read as "hybrids only" | `rsa_key_transport_is_key_establishment` |
| C1b-5 | fixed | Every word of a name is known, filler, a number or not understood; a digest speaks for the name only when nothing else is left | `a_digest_does_not_speak_for_an_unread_part` |
| C1b-6 | fixed | A post-quantum name needs a parameter set that exists, and no mark that is not understood | `a_post_quantum_set_that_does_not_exist_is_unknown` |
| C1b-7 | fixed | A broken digest or cipher, or a weak classical part, beside a post-quantum name is added to the result | `a_post_quantum_name_hides_no_broken_part` |
| C1b-8 | fixed | The snapshot renders `hash_from_oid`, the curve OIDs, RSA/DH at 6144 bits, and a full row for every result of the outside name lists. "REVIEW NEEDED" works for `spellings.txt` too | the five mutations below; `every_result_has_a_full_row`, `a_safe_line_of_the_spellings_is_flagged_for_review` |
| C1b-9 | fixed | `all` is SSLv3, TLS 1.0 and TLS 1.1. Read now: `SSLProxyProtocol`, `SSLProxyCipherSuite`, `SSLOpenSSLConfCmd` and `ssl_conf_command` with the commands of SSL_CONF_cmd(3), the `proxy_`, `grpc_`, `uwsgi_`, `zone_sync_` and `js_fetch_` forms, `ssl_dhparam`, `MinProtocol`, `MaxProtocol`, `Protocol`, `SignatureAlgorithms`, stunnel's `ciphers`; for SSH `HostbasedAcceptedKeyTypes`, `GSSAPIKexAlgorithms`, `Cipher`, `Protocol 1`, `FingerprintHash`, `RequiredRSASize`. Any other setting whose name is about TLS or SSH cryptography, and HAProxy's `bind ... ssl ... ciphers`, is counted: the scan is incomplete, with a warning that has the number and the first line but no text of the file | `apache_all_is_every_version`, `settings_that_were_ignored_are_read`, `settings_that_are_not_read_are_counted`, `a_setting_that_is_not_read_makes_the_scan_incomplete` |
| C1b-10 | fixed | The mode is passed on for every block cipher; ECB is broken and in the name (`SM4-ECB`) | `ecb_is_broken_for_every_cipher` |
| C1b-11 | fixed | Rules for the calls of adv-9 and adv-10 and their neighbours: suites named `SSL_..._WITH_...`, OpenSSL `EVP_*`, `MD5_Init`, `DES_*`, names and cipher lists, PHP `hash`/`hash_hmac`/`md5`/`sha1`, Ruby digests and HMAC, PyCryptodome hashes, RC2 and HMAC, `SecretKeyFactory`, Go `md4`, `ripemd160`, PBKDF2 and HKDF, `crypto.hash`, C# `HashAlgorithm.Create("..")`. New `source/versions.rs`: SSL and TLS below 1.2 offered in code is a protocol finding | `calls_to_broken_algorithms_are_found`, `declarations_messages_and_methods_are_no_calls` (true negatives); unit tests in `source/versions.rs` |
| C1b-12 | fixed, but for what is the owner's | See the table of classifications. The *status* of the sntrup hybrids and of FN-DSA is not changed (open points) | `the_smaller_classification_faults_of_the_second_review` |

### Signed reports (G-CRYPTO)

| Finding | Result | What changed | Test |
|---|---|---|---|
| C2b-1 | fixed | Keys that differ only in case, from each other or from a field that is read, are refused, with the folding of Go | attest.rs `a_key_in_another_case_is_a_second_reading`; core `keys_fold_as_in_go` |
| C2b-2 | fixed: honest text and an option | Without help the later report is still not shown to be the latest. The output and the diff say so, and signing.md no longer claims it. New: `--after-sha256`, `--after-not-before` | signed `an_older_report_passes_only_with_a_note_or_is_refused` |
| C2b-3 | fixed: honest text and an option | New: `scan --subject` and `diff --subject`. Without `--subject` the output says that the subject is only a directory name. The scope part is U78b-4 | signed `a_subject_can_be_given_and_expected` |
| C2b-4 | fixed | A proven reversal is refused whatever the flags; `--allow-unordered` accepts equal or missing times only | signed `reports_in_the_wrong_order_are_never_compared` |
| C2b-5 | fixed | A P-256 key must be an uncompressed point, and a key of the type its line names; else an error | attest.rs `a_p256_key_is_an_uncompressed_point`, `a_key_is_of_the_type_its_line_names` |
| C2b-6 | fixed | A CBOM subject that was cleaned or cut in reading equals none, also not itself; `--allow-subject-change` accepts it | signed `a_subject_that_was_altered_in_reading_equals_none` |
| C2b-7 | fixed | The diff names signers, keys, SHA-256, exceptions, limits and UNREVIEWED in every format (`signed`, own experimental schema) | signed `every_format_says_what_the_signatures_show` |
| C2b-8 | fixed | Output or a message that cannot be written ends in exit 2, in every command. Not covered: `--help` and `--version`, which clap writes (exit 0) | scope `output_that_cannot_be_written_ends_in_status_2` |
| C2b-9 | fixed | `attest` does not hold the values it does not need: a 20 MB `version` took 703 MiB before and 33 MiB now | attest.rs `the_head_of_a_report_is_short_text_in_an_object` (values; the memory was measured by hand) |
| C2b-10 | fixed | At the default signature path only a regular file is read, without waiting; a repeated key in a signed report is refused; an array is no report; `attest -o` onto its own input is refused | signed `a_pipe_where...`, `a_signed_report_that_repeats_a_key_is_refused`, `attest_does_not_overwrite_what_it_is_about`; attest.rs as in C2b-9 |

### Keys, certificates and secrets in reports

| Finding | Result | What changed | Test |
|---|---|---|---|
| U1b-1 | fixed | A new reader in `untrusted.rs` follows literals, brackets, calls and names, and masks the literal arguments of calls that take a key; the argument that names the algorithm stays. The three calls of the finding, and a table for every language the scanner reads | core `the_key_of_a_common_call_is_masked_in_every_language` (`languages.rs`, 191 lines of code, each with several secrets); e2e `no_piece_of_a_secret_is_in_any_output` |
| U1b-2 | fixed | Byte lists with casts, suffixes, signs, `0b`, characters, and items wider than a byte | core `the_forms_that_reviews_found_shown_are_masked`; e2e, same test |
| U1b-3 | fixed | `Context` reads the file once, so evidence is masked by what is open around its line: a call that began on an earlier line, a literal in parts, a value on the next line. Runtime selections and followed helpers go through it too | core `a_line_inside_a_call_is_masked_as_the_call_is`, `a_context_never_shows_more_than_the_line_alone`, `a_line_after_a_call_or_among_names_stays`; e2e, same test |
| U1b-4 | fixed | Values of secret names: defaults of `getenv` and `process.env`, `props.put`, raw strings, the next line, `#define`, SQL, YAML, `.env`, command options. A constant is shown only if neither its value nor its **name** speaks against it | core `the_forms_that_reviews_found_shown_are_masked`, `a_constant_is_shown_only_when_its_name_and_value_allow_it`, `languages.rs` |
| U1b-5 | fixed | `safe_identifier` (library name, version, purl) masks credentials in the user part, path and query of an address | core `an_identifier_shows_no_credential_of_an_address`; e2e `no_credential_of_a_declared_name_or_version_is_in_any_output` |
| U1b-6 | fixed, with a measured rest | A quoted literal is judged as a whole too; a password with `/`, `@` or `:` in an address is masked. Of 4000 random strings of 16 / 20 / 32 / 40 characters, still shown: base32 1.7 / 0.4 / 0 / 0 % (before 22 / 11 / 0.1 / 0), base85 15 / 9 / 1 / 1 % (before about 99), Z85 22 / 12 / 2 / 1 %, ascii85 22 / 16 / 3 / 2 %. The module comment has the table | core `the_documented_limits_of_random_text_hold`, `the_forms_that_reviews_found_shown_are_masked` |
| U1b-7 | fixed | An apostrophe without a partner no longer switches rule 4 off | core `the_forms_that_reviews_found_shown_are_masked` (`/* it's */ ...`, `// don't: ...`), `a_line_inside_a_call_...` |
| U1b-8 | fixed | No directive that AegisQ reads in httpd, nginx or OpenSSH files looks like a secret to the masking rules | protocols.rs `no_directive_that_is_read_looks_like_a_secret` |
| U1b-9 | fixed | After all rules: a file named as a key or certificate in which none was found is `skipped_unreadable`, with a warning. Exceptions: an empty file; a `.pub` file of comments and words (two existing tests ask for it). BER (`30 80`) counts under any name | `material.rs` `a_key_file_that_nothing_could_read_is_counted` (18 extensions, 5 contents); e2e `a_private_key_in_another_form_...` (the gate fails) |
| U1b-10 | fixed for the listed forms | New `material/shapes.rs`: JWK (RSA, EC, OKP, AKP, oct, and Azure's `-HSM`), base64 PEM at all three alignments, base64 DER without a header (PKCS#8, encrypted, SEC1, PKCS#1, DSA, PKCS#12, JKS), `RSAKeyValue`/`DSAKeyValue`, age, WireGuard, DNSSEC, OpenPGP packets, GnuPG key files. The value is not decoded and is in no output. Public forms give no private key. Not found: listed in the module comment and in C35 of COMPLETENESS_MATRIX | shapes `private_keys_without_a_pem_header_are_found_and_not_shown`, `public_forms_and_words_about_keys_are_no_private_keys`, `a_key_with_a_header_is_found_once`, `two_mebibytes_of_a_key_form_...`; e2e |
| U1b-11 | fixed | Header in two literals, with `\u002d`, `&#45;`, `%20`, `+`; non-ASCII label with data after it (reported as `(label not shown)`), another odd label with data: counted; PuTTY and ssh.com headers in JSON, YAML, comments, after a byte-order mark | `material.rs` `a_header_in_another_spelling_is_found_or_counted`; shapes |
| U1b-12 | fixed | 2000 findings for SSH public keys in one file, the other lines counted as not read | `material.rs` `ssh_public_keys_past_the_limit_are_counted` |
| U1b-13 | fixed, but for adv-11 | Masking runs on text without invisible characters; the list has U+3164, U+115F, U+034F and the variation selectors; `--feed-subject` with a credential is refused (the error does not repeat it); the notebook kernel goes through `safe_name`; a PEM key in a certificate name is masked; `@` in Markdown stands in a code span; algorithm names outside the word list stay. **adv-11 (file and member names are never masked) is not changed:** a finding must name its file, and a masked path could not be opened or waived; wording for T2 below | core `an_invisible_character_does_not_split_a_secret`, `an_unknown_algorithm_name_stays_...`, `an_identifier_shows_...`, markdown test in `tests.rs`; `feed.rs`; e2e |

### Source code analysis

| Finding | Result | What changed | Test |
|---|---|---|---|
| U2b-1 | fixed | Not rule by rule: `lexical::tight` takes out spaces, line breaks and comments between a receiver, its member and the bracket before any rule or runtime-selection pattern sees the text, in all ten languages, on lines, rendered calls and long lines. Offsets map back, so line and evidence stay those of the file. Strings and comments keep their text | `a_gap_between_the_parts_of_a_call_hides_nothing`, `a_gap_makes_no_call_of_other_text`, `a_gap_wider_than_a_window_hides_nothing`; `source::lexical` unit test `what_stands_between_the_parts_of_a_call_is_left_out` |
| U2b-2 | fixed | Whether a match opens a string literal is decided by the literal's start and at most 32 bytes, not by reading back over a long string | source.rs `a_long_string_full_of_quoted_names_is_read_in_linear_time` |
| U2b-3 | fixed, by a linear method, not a clock | Import statements of Python and Go are read by a hand-written reader, each byte once; Rust trees share their path; positions of strings on a long line are computed once per line; the rules of a language are tried through one `RegexSet`. Qualified text is bounded (256 KiB and twice the file); past that, or past the cap on names, the file is a coverage failure (`skipped_unreadable`) with a warning. PHP, C and Kotlin long lines checked | `a_hostile_file_does_not_take_long`, `imported_names_that_make_a_file_grow_are_a_coverage_failure`; `source::imports` unit test `statements_that_do_not_end_are_read_in_linear_time` |
| U2b-4 | not changed at that time. Since 2026-12-25 the C parsers run in a process of their own, so such a file no longer ends the scan ([the later RESPONSE.md](../2026-12-25/RESPONSE.md)) | In third-party code; its details stay out of this repository. The limits and the fuzz target of T5b in THREAT_MODEL.md apply | none |
| U2b-5 | fixed | Constants have a scope in each of the six grammars. A local of another function, a class attribute read as a bare name in a Python method, a name a base class, another part of a partial class or an enclosing Rust module may define: no value, so the finding has no size | `a_constant_of_another_scope_is_not_the_size_of_a_key`, `a_constant_in_scope_is_the_size_of_a_key` (true positives) |
| U2b-6 | fixed | The receiver is read from the signature (`self`, `&mut self`, `self: Arc<Self>`), and from the call (`x.m(..)` against `T::m(x, ..)`) | `a_receiver_does_not_shift_the_arguments_of_a_wrapper` |
| U2b-7 | fixed | `?.`, `f?.(x)`, `!!.`, `!.`, `&.` and `?->` read as the plain joint, in rules and in runtime selections | `an_optional_call_is_a_call` |
| U2b-8 | fixed | `new(...)` gets the class of its declaration, with syntax and with line rules. Without a declared type nothing is guessed | `a_target_typed_new_creates_what_the_declaration_names` |
| U2b-9 | fixed | A captured size must be code, an argument of this call and a whole argument: not in a comment or string, a nested call or an expression (`1024 * x`, a default after "or"), and not one a later spread can replace. Otherwise the finding has no size | `a_number_that_is_not_the_argument_is_not_the_size` |
| U2b-10 | fixed | Calls among the arguments no longer end them; renamed and dot imports in Go, `using X =` and `using static` in C#, `import .. as` in Kotlin, `import a as b, c as d`, `await import`, `import x = require`; `Md5::default()` and `new_with_prefix` | `a_call_among_the_arguments_does_not_end_them`, `an_import_under_another_name_is_followed` |
| U2b-11 | fixed, but for `#if false` | Java target in brackets; names spelled with `\u`, `@`, `r#` or full-width letters; `#pragma`, `#nullable`, `#region` text; unknown Python decorators and JS `arguments`; a call over 2,000 bytes is matched by its start instead of being dropped; ARCHITECTURE.md. **`#if false` is not changed:** which branch is compiled is not known from the file (symbols come from the build), so both are scanned, which reports more. The header of `csharp.rs` says so | `a_name_that_is_bound_again_in_another_spelling_has_no_value`, `a_wrapper_that_can_change_its_arguments_is_not_followed`, `csharp_directives_are_text`, `a_call_with_long_arguments_is_found` |

### Archives, images and executables

| Finding | Result | What changed | Test |
|---|---|---|---|
| U3b-1 | fixed | A zip that a reader finds from the end of the file is read whatever the first bytes say: class file, JKS/JCEKS/PKCS#12, DER, ELF/PE, tar, gzip (`binary::scan_behind`, `dispatch`). What follows a class file or a key store and is no zip is counted; their ends are taken from their own lengths. | HC `a_magic_in_front_of_a_zip_does_not_hide_it`, `data_behind_a_class_file_or_a_key_store_is_counted`; `jar.rs` `a_key_store_ends_where_its_structure_says`. Control: both HC tests fail. The `jar.rs` test is for a function that the base does not have |
| U3b-2 | fixed | Own reader of the zip structure: every directory that Java, Python, Go or `unzip` follows is read, and every byte belongs to an entry or a known structure, or is counted. Method, sizes, checksum and name are compared with the local header; data left over by the decoder and shared bytes are counted. | HC `every_entry_that_a_reader_finds_is_read_or_counted`, `ordinary_zips_are_complete` (guard against counting too much). Control: the first fails |
| U3b-3 | fixed | The end record is looked for backwards as the readers do, with data before and after. What stands before the first entry is scanned as a file of its own. | HC `a_zip_behind_a_prefix_is_read_whatever_follows_it`. Control: fails |
| U3b-4 | fixed | `path` and `linkpath` of a global PAX header are applied. GNU tar, Python and Go differ on several mixes of `g`, `x` and `L` headers: the member is then counted. | HC `a_global_pax_path_names_the_members`; `oci.rs` `names_are_those_that_the_readers_give` (14 mixes; the expected names come from running the three programs). Control: both fail |
| U3b-5 | fixed | Whiteouts look names up by range, without copies. Each gzip member is charged 512 bytes. The 100:1 ratio holds for all levels of a top-level file together (at least 1 MiB). | HC `many_whiteouts_and_layers_are_quick`, `empty_gzip_members_are_charged`, `what_comes_out_of_an_archive_is_bounded_by_its_own_size`; `limits.rs` `an_artefact_is_decompressed_in_proportion_to_its_own_size`. Control: 25 s against a limit of 20 s; more than 100 s; fails |
| U3b-6 | fixed | Findings are bounded in bytes: per file min(32 MiB, max(4 MiB, 1,000 times its size)), per scan 96 MiB. A label keeps to about 1 KiB; a long name loses its middle, so that the rules that go by file names still see the end. What is dropped is counted. | HC `the_bytes_of_the_findings_are_bounded_and_the_rest_is_counted`, `a_long_name_keeps_the_rules_of_its_end`. Control: both fail |
| U3b-7, PEM outside members | fixed | Comments, extra fields, names and gaps are searched for PEM headers. | HC `a_key_beside_the_members_of_a_zip_is_found`. Control: fails |
| U3b-7, tar behind a zero block | fixed | Read as a tar. | HC `tars_that_only_look_damaged_are_read`. Control: fails |
| U3b-7, hard link | fixed | The note "not in the final file system" is given only when no name of the file is left, every layer was read whole, and the image names all its layers. | HC `a_file_with_another_name_is_not_said_to_be_deleted`. Control: fails |
| U3b-7, second PAX header | fixed | The mark of a sparse member stays. | HC `a_second_pax_header_does_not_hide_that_a_member_is_sparse`. Control: fails |
| U3b-8, `.dynsym` | fixed | The symbols are compared with the dynamic table that the loader uses (hash tables, else the string table); a shorter list is counted. | tests in `elf_pe.rs`. Control: base says complete |
| U3b-8, renamed libraries | fixed | The suffix that auditwheel and delvewheel add (a hyphen and 8 to 64 hexadecimal digits) is taken off. | `elf_pe.rs`, table of library names. Control: base gives none for `libcrypto-d3570994.so.1.1` |

### Terraform and cloud key exports

| Finding | Result | What changed | Test |
|---|---|---|---|
| U4b-1 | fixed | The end of each JSON value in a cloud key export is found once; an error's position is no longer counted from the start of the text for every value | cli_json.rs `many_values_in_a_row_are_read_in_linear_time` |
| U4b-2 (U4-F6 partly; r1-2, adv-1) | fixed | A known field (`Keys`, `key`, `name`, `primary`) whose value has not the expected shape is searched like any other member. An export that names keys and shows no spec is counted | `a_known_field_name_hides_no_key`, `keys_named_without_a_spec_are_counted` |
| U4b-3 (r1-4) | fixed | Every `dynamic` or nested block variant is reported, at medium confidence. Two names for one attribute that contradict each other give both | `every_conditional_block_is_reported`, `two_names_with_two_specs_are_both_reported` (both readers) |
| U4b-4 (adv-2) | fixed | `versionTemplate` is labelled as the template of new versions, medium confidence. A post-quantum template without the list of versions is a warning and a coverage failure that names the `gcloud` command. Google's REST reference for CryptoKey is cited in the code. `google_kms_crypto_key_version` in state shows a version's own algorithm | `a_post_quantum_template_does_not_rate_the_key`, `a_version_in_state_shows_its_own_algorithm` |
| U4b-5 (adv-3, r1-6) | fixed | `key_algorithm`, `key_type`, `key_size` and siblings; values inside maps and lists. The free text `description` does not count | `module_calls_that_set_a_key_spec_are_counted` |
| U4b-6 (U4-F8 partly; r1-3) | fixed | A note names a value only when the evidence shows it. I looked at every note, warning and error in `kms/` and `ai/`: the rest are fixed text, numbers and error kinds | `a_masked_value_is_in_no_note`, `no_value_reaches_a_note_or_a_closed_field` |
| U4b-7 Azure names over 64 characters | fixed | Counted: the key is reported, without its name | `keys_named_without_a_spec_are_counted` |
| U4b-7 `list-aliases` | fixed | Counted: it names keys without a spec | the same |
| U4b-7 Terragrunt, stack and other file names | fixed | `.tfvars`, Terragrunt, Stacks and `terraform show -json` are counted | `files_that_are_not_read_are_counted` |
| U4b-7 `awscc` replicas | fixed | `awscc_kms_replica_key` is read | `defaults_are_not_assumed_where_they_do_not_hold` |
| U4b-7 UTF-16 without a mark | fixed | JSON only, by the zero bytes (RFC 4627, 3). JSON Lines too | `other_encodings_and_json_lines_are_read` |
| U4b-7 state inside a saved plan, renamed state | fixed | State is known by its content too, and needs `--include-tfstate` | `state_is_known_by_its_content_too` |
| U4b-7 override file without a spec | fixed | No default is assumed in an override file or a data source | `defaults_are_not_assumed_where_they_do_not_hold` |
| U4b-7 and U4-F11, text of T33 | wording below | The lead applies it | none |

### AI discovery

| Finding | Result | What changed | Test |
|---|---|---|---|
| U5b-1 (U5-F6 partly; r1-1, r1-7, adv-3) | fixed | Servers are found at any depth under the keys clients use, at the top level of a known file, in `devcontainer.json`, `.code-workspace`, Zed and opencode files. A list, a string, an entry without command or address, a known file without servers, YAML in flow style and TOML profiles are a warning and a coverage failure | `u5b_1_*` (4), `servers_in_other_forms_are_listed_or_counted` |
| U5b-2 (r1-5, adv-4) | fixed | `-c`, `--call`, a shell, an interpreter or a path as the command: no package and no pin on the server; what is installed is listed beside it. The same for `bunx` and `uvx --from`. A command not named like the package gets a note | `u5b_2_a_call_is_not_the_package`, `an_approved_name_does_not_approve_what_else_runs` |
| U5b-3 | fixed | Comments, brackets and constants that never end are searched once, not again from every place | callsite.rs `repeated_open_ends_are_read_in_linear_time` |
| U5b-4 (U5-F2 partly; r1-2, adv-9) | fixed | Options chained to the constructor, or given through its variable or field in the same file (`c.base_url = x`, `c.with_options(base_url=x)`; Python and JavaScript), give `unresolved` | `u5b_4_later_options_make_the_route_unresolved` |
| U5b-5 (U5-F14 partly; r1-4) | fixed | Every `npm_config_*` and `bun_config_*` that is not known to be harmless counts as another index. `PATH`, `LD_*`, `DYLD_*` leave the package without registry and pin. `cwd` and `envFile` give a note | `u5b_5_what_can_change_the_package_shows` and the CLI policy test above |
| U5b-6 | fixed | A version with a token or a random part is dropped (also `=sk-...`, `1.0+hf_...`); hashes, dates and Go pseudo-versions stay. A family name with one: the asset stays, under the family's name, with a note and without a purl | `manifests.rs` `a_key_in_a_version_or_a_name_reaches_no_field`, `versions_and_names_with_a_hash_or_a_date_stay`; e2e |
| U5b-7 C# target-typed `new`, renamed imports (adv-6) | fixed | Python, JavaScript (default, named, namespace, `require`), C# `using X =`, Go and async-openai; `new OpenAI.Chat.ChatClient(...)` too | `u5b_7_renamed_and_target_typed_clients_are_found` |
| U5b-7 notebooks (adv-5) | fixed | The code cells go through the endpoint, model and call-site rules, at the notebook's lines | `a_notebook_gives_the_ai_assets_of_its_code` |
| U5b-7 comment markers (adv-8) | fixed | Each configuration format and language has its own markers | `u5b_7_comment_markers_are_those_of_the_format` |
| U5b-8 lone carriage return (r1-6) | fixed | It ends a `//` comment, as do U+2028 and U+2029 | `u5b_8_a_comment_ends_at_a_lone_carriage_return` |
| U5b-8 password in an image reference (r1-8) | fixed | Only `sha256:` or `sha512:` with hexadecimal digits is a digest; anything else before the `@` is not recorded | `u5b_8_an_image_reference_holds_no_password` |
| U5b-8 `default-provider` with a visible argument (U5-F12; r1-9) | fixed | Java `.backend`, and an HTTP client, proxy, `fetch` or transport of its own: `unresolved`. In Python `httpx.Client(...)` written out without proxy, transport, mounts or base URL does not count | `u5b_8_an_own_transport_makes_the_route_unresolved` |
| U5b-8 bare values of formats that are not read (U5-F5 partly; r1-12) | fixed | `context_servers`, `mcp.servers` and `mcp` count as naming servers, so no bare value of them is taken as a model | `u5b_1_servers_are_found_in_every_place`; by hand with the r1-12 file (old: two values listed as models; new: none) |
| U5b-8 `from mistralai import Mistral`, Bedrock and Vertex classes (r1-10) | fixed | | `u5b_7_renamed_and_target_typed_clients_are_found` |
| U5b-8 `gateway` and the scheme (r1-11) | fixed | Only `http`, `https`, `ws`, `wss` | `u5b_8_a_gateway_is_reached_over_http` |
| U5b-8 `gpt-5.1`, host with a path (adv-10) | fixed | | `u5b_8_model_versions_and_hosts_without_a_scheme` |
| U5b-8 `.mcp.json` in UTF-16 without a mark (adv-10) | fixed | By the change for U4b-7 | `other_encodings_and_json_lines_are_read` tests the decoding; no test with an MCP file |
| U5b-8 AIBOM shows the base URL only in the `bom-ref` (adv-10) | not changed | `aegisq-report` is not mine. Nothing is lost: the address is in the JSON report | none |
| U5b-8 a directory name that holds a key is printed (adv-10) | not changed | Masking a path would make the finding impossible to locate, and paths belong to every rule, not to AI discovery. Known residual | none |

### Server probe

| Finding | Result | What changed | Test |
|---|---|---|---|
| U6b-1 | fixed | Only the first connection can make a target unreachable. A later one that is refused, that STARTTLS refuses or that the budget leaves no time for makes its check "not determined": a warning and a coverage gap; everything seen before is kept. No connection was added (9 for `tls`, 7 after STARTTLS, 1 for `ssh`), the budget is unchanged | `a_refused_later_connection_takes_nothing_back` (server stops after 3 to 9 connections; nothing listening), `a_refused_later_starttls_takes_nothing_back`, `a_target_cut_short_by_the_budget_keeps_what_was_seen` |
| U6b-2 | fixed | A ServerHello for SSL 3.0, TLS 1.0 or TLS 1.1 in answer to any of the probe's hellos is a `probe.tls.version` finding and counts as classical, beside a hybrid group and after STARTTLS too. Only the version and suite of the ServerHello are read; no key schedule was written. TLS 1.2 in answer to a TLS 1.3 hello counts in the same way. A version that does not exist is "not determined" | `an_older_version_in_any_answer_is_reported` (3 versions, every connection), `a_server_with_only_an_old_version_is_reported`, `tls_1_2_in_answer_to_tls_1_3_counts`, `a_nonsense_version_is_not_determined`; OpenSSL `-tls1` in `legacy_tls.rs` |
| U6b-3 | fixed, on the probe's side | Each certificate the server sends is parsed and counted alone. One that is not read, or whose key is not, gives a finding "Unreadable certificate" (`unknown`), a warning with its place in the chain and a gap. `material.rs` was not touched | `a_certificate_that_cannot_be_read_is_reported` (good, broken date, no DER) |
| U6b-4 | fixed | A banner `SSH-1.99-` or `SSH-1.x` is a `probe.ssh.version` finding with weak version `SSHv1`, critical, beside a hybrid too | `a_banner_that_names_ssh_1_is_reported` |
| U6b-5 | fixed | "although other handshakes succeeded" and the remark on large ClientHellos are written only if a classical group succeeded alone | `the_size_of_the_client_hello_is_not_blamed_without_a_reason` |
| U6b-6 | fixed | A probe report has `coverage`. `--fail-on` exits 1 for an incomplete probe; new `--fail-on-incomplete` and `--allow-incomplete`, by the same code as `scan`. `diff` does not count a probe finding as resolved unless the later report has findings for the target and no gap for it; a warning names the targets | cli `an_unchecked_target_fails_the_gate_as_an_incomplete_scan_does`, `diff_does_not_call_an_unchecked_target_resolved` |
| U6b-7 r1-3, adv-6 | fixed | A name with a dot is looked up with a final dot, so no search list applies. Names in the hosts file are looked up as written (the C library does not match them with the dot). SNI is unchanged | `lib.rs` `a_full_name_is_looked_up_as_it_is` (the spelling only) |
| U6b-7 r1-4 | fixed (text) | `mask.rs`: the module comment says that a text cut without an ellipsis can show up to seven characters. No code changed | none |
| U6b-7 r2-4 | fixed | "accepts X but not Y" only if Y was refused | `a_group_without_an_answer_is_not_called_missing` |
| U6b-7 r2-6 | fixed | `handshake_failure` or `insufficient_security` for every group alike, with no handshake completed and TLS 1.2 not chosen, is "not determined" | `a_refusal_of_every_group_alike_is_not_about_the_group`, `an_openssl_server_with_an_ed448_certificate_is_not_determined` |
| U6b-7 r2-7 | fixed | What is open is said also when nothing else succeeded | `a_refusal_of_every_group_alike_is_not_about_the_group` |
| U6b-7 r2-8 | fixed | Text of the Markdown report on the TLS 1.2 check | none (text) |
| U6b-7 adv-4 | fixed (second option of the report) | After STARTTLS a classical key exchange counts as offered, since TLS 1.0 and 1.1 are not tried, and a note says so. The two hellos are not sent: THREAT_MODEL T8 promises the bytes | `untested_versions_after_starttls_count_as_classical` |
| U6b-7 adv-5 | fixed | Equal names are read once, and at most 256 different ones; the rest is one `unknown` finding and a gap | `a_flood_of_names_is_cut_and_said` |
| U6b-7 adv-7 | fixed | A key size from the server that contains the proxy's credential is masked unless it is a usual size (so `RSA-1024` stays) | `a_password_of_digits_does_not_come_back_as_a_key_size` |
| U6b-7 adv-8 | fixed | A silent SSH server gives the timeout text; MAC `none` is broken, not "unrecognised" | `ssh_details_are_said_plainly` |
| U6b-7 r2 info (H-3) | fixed | `repo_hygiene.rs` reads `fuzz/Cargo.toml` and the fuzz sources too | `the_probes_record_only_verifier_stays_in_the_probe` |
| U6b-7 r2 info (T8) | wording below | T8 is the lead's | none |

### Vector files, reports, `diff` and CBOM

| Finding | Result | What changed | Test |
|---|---|---|---|
| U78b-1 | fixed | `diff` matches by the full identity (path, detector, asset, algorithm, usage) and number. A CBOM has no detector, so there the fingerprint AND the rest of the identity must agree. A finding with the fingerprint of a different earlier one is new, with a warning. The fingerprint and how it is calculated are unchanged. 1.0 reports have the whole identity; 1.0 CBOMs have path, usage and algorithm; both compare without false "new" (compat tests). AI assets match by identity too. SARIF and the feed only write the fingerprint; suppressions and waivers never used it | identity `a_file_name_chosen_for_a_fingerprint_hides_nothing`, `equal_findings_are_matched_by_number`; scope `a_file_name_chosen_for_a_fingerprint_does_not_pass_the_gate` |
| U78b-2 | fixed | Every algorithm that the name and the OID of a finding give counts for a deny rule (`aegisq_core::recognised`). A waive rule must cover all of them, so none became wider. `policy check` lists them (`recognised`, additive) | cbom `a_rule_matches_every_algorithm_a_name_or_an_oid_gives`, `a_waiver_covers_every_algorithm_of_a_finding`; policy `the_digest_in_a_signature_algorithm_counts`, `names_that_aegisq_writes_have_no_other_reading` |
| U78b-3 | fixed | References are held once and not copied. The test input stays at 140 MiB; the old code ends at a limit of 6 GB | `cbom_memory.rs` `references_are_not_copied` |
| U78b-4 | fixed | A smaller declared scope of the later scan (new `--exclude`, no `--include-vendored`/`--include-tfstate`, `--no-syntax`, fewer languages, probe targets not checked) makes the diff inconclusive and `--fail-on-new` exit 1; `--allow-incomplete` accepts it. `scope_reduced` in JSON. Equal or larger is quiet. If one side does not say its scope: a warning only | identity `a_smaller_later_scope_is_inconclusive`; scope `a_smaller_scope_fails_the_diff_gate_in_both_formats`; probe_cli `diff_does_not_call_an_unchecked_target_resolved` |
| U78b-5 | fixed | The evidence of suppressed findings is compared, not their number. CBOMs carry a digest of the evidence for it. A CBOM of 1.0 has none: a warning says that it cannot be told. A private key marked as suppressed counts as active | identity `a_new_finding_behind_a_new_suppression_is_new_when_an_old_one_leaves`, `a_private_key_is_never_suppressed`; scope `a_suppression_moved_to_another_use_does_not_hide_a_new_one` |
| U78b-6 | fixed | No error or note of the readers quotes the document, for `ai_assets` and `schema_version` too. One shared function, `one_reading::json_error` | cbom `no_message_quotes_a_value`, `errors_do_not_quote...` |
| U78b-7 | fixed | What a CBOM says and AegisQ does not understand is unknown; a protocol is read by everything it says; the worst decides | cbom `a_property_that_does_not_fit_is_never_safe`, `a_protocol_is_read_by_everything_it_says` |
| U78b-8 | fixed | A private key under another asset type is refused | cbom `a_private_key_under_another_asset_type_is_refused` |
| U78b-9 | fixed | Components are read wherever they stand, others are counted in a note, and `compositions: incomplete` is read | cbom `components_are_read_wherever_they_stand` |
| U78b-10 | fixed | Assumptions are compared with CBOMs too. `diff` notes a report that contradicts itself or has an unknown policy origin. Bench: `S.JSON` and sets in subdirectories are named, or refused with a manifest; a provider asked for that skipped a part is named on stderr with the number (exit still 0); repeated keys and lists in place of objects are refused in sets and answers; errors quote nothing | identity `other_assumptions_are_seen_in_a_cbom`; scope `a_report_with_fewer_findings_than_it_counts_is_noted`; `acvp_input.rs` (2 new), `external_provider.rs` `an_answer_has_one_reading`, `bench_cli.rs` `a_named_provider_that_skipped_a_part_is_named` |

### Policy rules and evidence

| Finding | Result | What changed | Test |
|---|---|---|---|
| U9b-1 | fixed | Under `--policy-sha256`, a rule that names a scope the scan did not have is an error (exit 2), also with `--trust-scanned-scopes`; without a pin a warning. `check_scopes` in `cmd/policy.rs`, `undefined_scopes` in `rules.rs` | `report_gates::a_pinned_rule_whose_scope_the_scan_did_not_have_is_an_error` |
| U9b-2 | fixed | A missing or unknown `policy_origin` counts as untrusted: with a pin and scoped rules exit 2 unless `--trust-scanned-scopes`; without a pin a note | `report_gates::a_scope_of_unknown_origin_is_not_trusted_under_a_pin` |
| U9b-3 | fixed | Missing coverage and the notes of the CBOM reader are in the output document (all formats), not on stderr only | `report_gates::a_report_that_contradicts_itself_is_not_passed_in_silence`, `rules.rs` (changed expectation below) |
| U9b-4 | fixed | The work of matching is counted (`MAX_STEPS` 10,000,000,000) and the check refused with exit 2 beyond it; patterns whose fixed start does not fit are not run, so everyday rule files are cheaper than before. The search for undefined scopes has the same limit | `rules::a_rule_file_that_takes_too_long_to_match_is_refused`, `patterns_for_other_directories_are_not_run`, `a_search_for_undefined_scopes_that_takes_too_long_is_refused`, `remembered_matches_are_the_matches` |
| U9b-5 | fixed | Contradictions inside a report or CBOM (complete, yet another `evidence_status`; complete with failures; a count that differs from the list; unreadable metadata) give a note, and any of the first two is read as incomplete | `evidence::tests::coverage_is_read_from_a_report_and_fails_closed`, the `report_gates` test of U9b-3 |
| U9b-6 | fixed | Hints for patterns with `//`, a `.` or `..` part, and alternatives that end in `/`; an empty scope or algorithm pattern is refused at load. Shared with the exclude patterns of `aegisq.toml` | `rules::a_rule_that_can_never_match_says_why` |

### Data policy engine

| Finding | Result | What changed | Test |
|---|---|---|---|
| U10b-1 | fixed | Obligations are collected as sets of flows (`FlowSet`, `Duties`), linear in the flows. The classification counts its steps too. `MAX_RUN_STEPS` 10,000,000,000 for a `policy test` run; exit 2 beyond it | `data_replay::u10b_1_*` (two), `flowset` unit tests |
| U10b-2 | fixed | The waivers of every cell without which the decision would be another are named (S-8.7) | `data_lowering::u10b_2_*` (two), `waivers_named` on generated policies |
| U10b-3 | fixed | Reroutes to different targets: `would_be` is `deny`, in every mode | `data_lowering::u10b_3_two_targets_are_a_deny_in_the_record_too` |
| U10b-4 | fixed | The error for a table header given twice repeats no key | data_policy_errors.rs `f11_a_table_header_given_twice_names_no_key` |
| U10b-5 | fixed | `class` is compared; a lower class is a loosening | `data_replay::u10b_5_a_lower_request_class_is_a_loosening` |
| U10b-6 | fixed | Coverage is kept as sets of indexes; a run records at most 1,000,000 ids and has at most 65,536 cases; exit 2 beyond | `data_replay::u10b_6_a_run_that_records_too_much_is_refused` |
| U10b-7 | fixed | A baseline without cases, or of another `schema_version`, is refused (exit 2) | `data_replay::u10b_7_a_baseline_that_compares_nothing_is_refused` |
| U10b-8 | fixed | An unknown project or environment matches every mode scope (strictest wins); an unmapped label is recorded (`unmapped_labels`) and restricts (P0Ab-11); `limit_counters` gives each limit its own count, and a limit without one is exceeded | `data_lowering::u10b_8_*` (two), `p0ab_11_*` |
| U10b-9 | fixed | The merged endpoints and other destination fields of an effective file are compared with the org part it carries (`beyond_org`); one mode per request, the strictest of any cell, and never below the org's | `data_resolve::u10b_9_a_merged_half_beyond_the_org_part_is_refused`, `data_lowering::u10b_9_*` (two) |
| U10b-10 | fixed | One spelling per endpoint (no mapped IPv6 address, no number that is not an IPv4 address, only real `xn--` labels, no path of one slash); more credential shapes in fixtures; ids of a baseline with the shape of a credential refused, not repeated; `always_overridden` for flows that decide no case; a note on a case that passes whatever the rules say | `data_engine::u10b_10_*` (two), `data_policy_errors::f15_*` and `u10b_10_every_refusal_says_something`, `data_replay::u10b_10_*` (four), `data_resolve::u10b_10_*` |

### Example policy packs

| Finding | Result | What changed | Test |
|---|---|---|---|
| PACKb-1 | fixed | As U78b-2: the packs recognise the names of other tools | `policy_packs.rs` `the_cnsa_pack_recognises_the_names_of_other_tools` |
| PACKb-2 | fixed | Skipjack, RIPEMD (all), Whirlpool, Tiger, GOST R 34.11, SIKE, Rainbow, Streamlined NTRU Prime are in the CNSA pack | `policy_packs::the_cnsa_pack_matches_every_known_name_it_does_not_name_as_passing` runs every name of the recogniser against the pack |
| PACKb-3 | fixed | Two new entries in the NIST pack from SP 800-131A Rev. 2: `nist-sp800-131a-weak-signature-key`, `nist-sp800-131a-weak-key-establishment`; violations today. The three descriptions say that pending does not mean allowed | `policy_packs::the_nist_pack_does_not_call_a_key_pending_that_is_disallowed_today`, `every_pack_says_that_pending_is_not_allowed_and_that_tls_1_2_passes` |
| PACKb-4 | fixed (named) | No rule: the scan does not report a server that offers TLS 1.2 only, so a rule would match nothing. The three headers name the gap, and the test fails on the day the scan does report it | as above |
| PACKb-5 | fixed | The NIST header quotes NIST's statement of 2026-12-03 and says that no new timeline was found on 2026-12-24. **Look again before a release** | text only |
| PACKb-6 | fixed | Pages corrected, CNSA 1.0 under "left out", the firmer sentences on 2030 quoted, RSA encryption with key establishment (2030), the firmer sentence before each "should" | `policy_packs::the_cnsa_pack_dates_rsa_encryption_with_key_establishment` |
| PACKb-7 | fixed | Page 10 quoted as the second way to a high risk; the FAQ of 15.04.2026 cited | text only |

### Mutation testing

| Finding | Result | What changed | Test |
|---|---|---|---|
| MUTb-1 | fixed | 1304:60 dropped from `docs/mutants/survivors.txt`; count corrected | xtask `the_survivors_list_parses_and_every_entry_stands_in_the_source` |
| MUTb-2 | fixed | 1074:9 is not equivalent: its second caller is reached by a reroute. Entry dropped, and a test kills it | `data_engine::mutb_2_a_flow_whose_require_is_unmet_carries_nothing_to_a_reroute` |

### Privacy designs (P0a, text only)

| Finding | Result | What changed | Test |
|---|---|---|---|
| P0Ab-1 | fixed | A class is lowered only when every category that brings it is dropped, or redacted and declared in `[categories] detected_by`, on every view; else deny `aegisq.class-not-lowered` with `not_lowered` | `data_lowering::p0ab_1_*` (thirteen), `property_nothing_added_lifts_a_deny`, bounded check E-12, `data_policy::p0ab_1_lint_reports_a_redaction_that_never_lowers` |
| P0Ab-1 | fixed (text) | DP 5.3 step 6, 4.3, declassification bullets, section 12 example, lint `lowering-never-honoured`; PD 2.3: the class is lowered only if a transform acted on every category (field dropped, or a detector declared with `detected_by`); otherwise deny. TM P132, G84. The engine is the work of `policy` (P0Ab-1-rule.md) | AT-30, AT-18 |
| P0Ab-2 | fixed (text) | VL 1.3.2: after a restore every version is unusable until ledger and provider confirm it, two operators; TM P127, G93 | AT-12 |
| P0Ab-3 | fixed (text) | PD 3.5 step 6, 3.6: definition of an expected hit; everything else halts. TM P134, G86 | AT-31, AT-05 |
| P0Ab-4 | fixed (text) | PD 2.2.2: a mapping is keyed by the exact code points. TM P135, G87 | AT-32, AT-07 |
| P0Ab-5 | fixed (text) | PA 4.4: every principal without a record of the new incarnation is `restricted` for one floor period; incarnation kept outside the store. TM P94, G94 | AT-24 |
| P0Ab-6 | fixed (text) | PD 4.2, PA 5: every field inspected or dropped; unknown response member dropped and counted, unknown event halts. TM P136, G88 | AT-33 |
| P0Ab-7 | fixed | Flows that require one transform are united: categories as a union, in the obligation of each part. `rehydrate_to` is not in the engine (a transform that restores values is refused at load) | `data_lowering::p0ab_7_flows_that_require_one_transform_are_united` |
| P0Ab-7 | fixed (text) | DP 5.3 step 6: union of categories, intersection of sinks (engine: `policy`, P0Ab-7-rule.md). G85 | AT-34 |
| P0Ab-8 | fixed (text) | PD 7.2, 7.4: a secret detector without a longest match forces `buffer-full`; lint for others. TM P109, G88 | AT-35 |
| P0Ab-9 | fixed (text) | PD 10.3, VL 1.10: deletion journal outside the store, replayed first. TM P138, G90 | AT-36 |
| P0Ab-10 | fixed (documents) | `docs/PLAN_2.0.md`: a classifier time-out denies | none (text) |
| P0Ab-10 | fixed (text) | PA 4.1, 9, 10, PD 4.1: deny in both enforcing modes. TM P139, G91 | AT-37 |
| P0Ab-11 | fixed | A part with a label that no map names is `restricted`, from below (it lifts no deny), and is reported. A project may not map such a label lower | `data_lowering::p0ab_11_*` (two), `data_resolve` (code `label-lowered`) |
| P0Ab-11 | fixed (text) | DP 4.2: an unmapped label is `restricted` and reported (engine: `policy`, P0Ab-11-rule.md). TM P133, G85 | AT-38 |
| P0Ab-12 | fixed (text) | VL 2.2, 2.4, 2.4.2, 2.5.1, 2.8: complete record table, presence per phase, list orders, first `seq`, genesis objects, counts, epochs, `policy_hash` over the file's bytes; `stream_set_hash` removed. G92 | AT-39; TV `ld-jcs-records`, `ld-jcs-negative` |
| P0Ab-13 | fixed (text) | VL 1.3.2: counter first, any difference denies; the checkpoint is withdrawn as a source of freshness. G93 | AT-12; TV `vk-versions` |
| P0Ab-14 | fixed (text) | VL 2.2, PA 4.1, PD: `field_path` holds names of the typed model, everything else `*`. TM P64, G92 | AT-15, AT-41 |
| P0Ab-15 | fixed except the points about aibom.md and RESPONSE.md | the points one by one below | see below |
