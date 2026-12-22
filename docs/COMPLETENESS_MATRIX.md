# Scan completeness: adversarial test matrix

Proposed, unreviewed. Measured at the commit that adds this file, on `dev/2.x` (1.1.0-dev).

This matrix lists every way we have found that `aegisq scan` can return a result that reads as clean (no findings, `coverage.complete: true`, a passing `--fail-on`) while the target holds cryptography that was not analysed. For each row it gives the required behaviour, what AegisQ does now, and the test that pins it. Rows marked **open** are known gaps: until they close, a complete scan does not cover them.

`complete-for-declared-scope` means only that every file inside the declared scope was read and given the rules that apply to it. It never means that all cryptography in that scope was found. The rules find only the patterns they match. On the held-out corpus split they find 5 of 44 labelled uses (docs/DISCOVERY_ACCURACY_REPORT.md). Zero findings is not evidence of security.

## How the rows were found

1. The coverage defects already fixed (DA-1, DA-2, DA-6) gave the first rows.
2. Every branch of `scan_bytes_xref` (`crates/aegisq-discovery/src/lib.rs`) that returns without running source rules was traced to the stats counter it increments.
3. For each one, a file holding RSA-1024 or MD5 was built so that it reaches that branch, and scanned with the release binary. A probe "reads as clean" when it gives 0 findings and `coverage.complete: true`.

Ten probes were run on 2026-12-20, before the DA-7 fix. Nine read as clean: an extensionless Python script, a UTF-16 C# file, `.tar.xz`, `.tar.bz2`, zstd, a single-file `.gz`, a Jupyter notebook, an empty directory and a directory of documentation only. The tenth, a `.zig` file, was already a coverage failure. A further probe of runtime-selected algorithms (`hashlib.new(name)`, `Cipher.getInstance(alg)`, `crypto.createHash(a)`) gave no finding and a complete scan; that row is open.

## Matrix

| # | Condition | Required behaviour | Current behaviour | Evidence (tests) | State |
|---|---|---|---|---|---|
| C1 | File in a language without rules (Swift, Elixir, shell...) | Incomplete | Coverage failure `unsupported-language`, by language | `da_1_*` (aegisq-discovery), `incomplete_gate.rs` | handled (DA-1) |
| C2 | Dependency or build directory not entered | Incomplete unless declared | Coverage failure `dependency-directory`; `--exclude` declares it out of scope | `da_2_*`, `declared_scope_exclusions_are_not_coverage_failures` | handled (DA-2) |
| C3 | File over the size limit | Incomplete | `too-large` | `every_file_seen_is_accounted_for`, `every_failure_counter_makes_the_scan_incomplete` | handled |
| C4 | Unreadable file, unlistable directory | Incomplete | `unreadable`, `unlistable-directory` | `every_failure_counter_makes_the_scan_incomplete`, `every_file_seen_is_accounted_for` (counts) | handled |
| C5 | Parser failure or parse budget exceeded | Incomplete or explicitly degraded | `syntax-fallback`: line rules ran, the scan is incomplete | `every_failure_counter_makes_the_scan_incomplete` | handled |
| C6 | Archive member, layer or executable part skipped: encrypted, oversized, malformed, nested too deep, walk stopped by a limit | Incomplete | `artefact-content`, counted in full past the per-archive warning cap | `da_6_*`, `content_not_analysed_inside_an_archive_fails_the_gate` | handled (DA-6) |
| C7 | Archive member in a language without rules, or with a syntax fallback | Incomplete, as on disk | Added to `unsupported-language` and `syntax-fallback` | `da_6_*` | handled (DA-6) |
| C8 | Archive or compressed file in a format AegisQ does not read: xz, bzip2, zstd, 7z, rar, lz4, lzip, compress, cab, xar, ar, or gzip that holds no tar | Incomplete | `unread-archive`, by format; before, a binary file (declared exclusion) | `da_7_*`, `nothing_analysed_and_unread_archives_are_failures_in_every_format` | handled (DA-7) |
| C9 | Extensionless script with a `#!` line | Its interpreter's rules, or counted as its language | Python, JavaScript/TypeScript, Ruby, PHP and JVM interpreters get their rules; shell, Perl, Lua, R and others count as `unsupported-language`; before, text that no detector recognised | `da_7_*` | handled (DA-7) |
| C10 | `#!` line naming an interpreter on no list (`awk`, ...) | Incomplete | Text that no detector recognised (declared exclusion) | `da_7_*` pins the current behaviour | **open** |
| C11 | Source in UTF-16 with a byte-order mark | Analysed | Decoded and scanned; `aegisq:ignore` comments in it honoured; before, a binary file | `da_7_*` | handled (DA-7) |
| C12 | Source in UTF-16 without a byte-order mark, UTF-32, or another encoding with NUL bytes | Incomplete or analysed | A binary file (declared exclusion) | none | **open** |
| C13 | Jupyter notebook | Code cells analysed in the kernel's language | Code cells scanned, findings at the notebook's own lines; a kernel without rules counts as that language; an unreadable notebook is `unreadable`; before, text that no detector recognised | `da_7_*`, `notebook::tests` | handled (DA-7) |
| C14 | Nothing analysed at all: empty target, documentation only, everything excluded | Never a conclusive pass | `nothing-analysed` | `da_7_*`, `every_failure_counter_makes_the_scan_incomplete`, `nothing_analysed_and_unread_archives_are_failures_in_every_format` | handled (DA-7) |
| C15 | Text file with an extension on no list that holds code (a language the lists do not name) | Incomplete | Text that no detector recognised (declared exclusion). The language list is finite | none | **open** (residual of DA-1) |
| C16 | Cryptographic API call whose algorithm is chosen at runtime (`hashlib.new(name)`, `Cipher.getInstance(alg)`, `crypto.createHash(a)`) | Unknown algorithm, reported | An uncertainty record per call (`coverage.uncertainties`, `coverage.runtime_selections`), in every format and beside the gate's outcome; not a finding, not a coverage failure: the scan stays complete and the exit status is unchanged. A call whose argument was resolved (a literal, or a constant the syntax analysis followed) is a finding instead. APIs: Python `hashlib.new`; the JCA's `getInstance`; Node `crypto.*` (also imported names) and WebCrypto `subtle.*`; OpenSSL by-name lookups and fetches; .NET `Create` by name; Ruby `OpenSSL::Digest/Cipher/HMAC`; PHP `hash*` and `openssl_*`. Not covered: Go and Rust (no pattern), selection APIs on no list, an argument on a later line without syntax analysis | `source::dynamic` tests, `c16_runtime_selected_algorithms_are_uncertainty_records` (aegisq-discovery), `runtime_selected_algorithms_are_uncertain_in_every_format` (incomplete_gate.rs) | handled for the listed APIs (owner decision 2026-12-20: uncertainty records) |
| C17 | Cryptographic pattern the rules do not support inside a supported language (value tables, data flow through variables, JWK `crv` strings) | Explicit uncertainty | No finding; the scan is complete | DISCOVERY_ACCURACY_REPORT section 7 lists the training misses | **open** |
| C18 | Imported helper not followed (cross-file call chains, more than one level) | Explicit analysis limitation | One level, behind `experimental-helpers`, off by default; nothing is reported for what is not followed | `helpers.rs` tests | **open** |
| C19 | Container image layer or manifest that does not match its digest | Unverified provenance | Followed, its findings labelled unverified (AQ-09); the scan stays complete because the content was analysed | `aq_09_*` (oci.rs) | handled |
| C20 | Symbolic links and special files | Declared | Never followed; declared default exclusion `link-or-special` | `every_file_seen_is_accounted_for` | handled (a linked source tree is not scanned, and the report says so) |
| C21 | Files inside a directory that was not entered | Counted | The directory is counted, its files are not (the walk does not enter it) | `da_2_*` | **open** (residual) |
| C22 | Incomplete scan with no findings | Never a conclusive pass | `--fail-on` exits 1; with `--allow-incomplete` the gate outcome is `inconclusive`, never a pass | `an_incomplete_scan_without_findings_fails_the_gate`, `allow_incomplete_changes_the_exit_status_only` | handled |
| C23 | The verdict in every output format | JSON, CBOM, SARIF, Markdown and text all carry it | `coverage` in JSON, `aegisq:coverage.*` in CBOM, a SARIF notification and run properties, a banner in text and Markdown | `every_output_format_carries_the_verdict_the_scope_and_the_gate`, `nothing_analysed_and_unread_archives_are_failures_in_every_format` | handled |
| C24 | The verdict in the inventory feed (`--inventory-feed`, experimental) | Carried | Not carried | none | **open** (roadmap P1.5) |
| C25 | The verdict through CodeProof and IntelligenceOS ingestion | Carried unchanged | Outside this repository; the Noetform specification (I-2, I-3) requires consumers to read `coverage` | none here | **open** (cross-repository) |
| C26 | AI asset discovery (`scan --ai`, experimental) | Its own completeness | Uses the same file coverage; no AI-specific completeness accounting | none | **open** |
| C27 | Source line longer than 2000 bytes (a minified bundle is one such line) | Analysed, or counted as not analysed | Matched in overlapping windows of 2000 bytes (400 bytes of overlap), comments and strings inert as on short lines; one finding per algorithm per line, with an excerpt at the match as evidence. Not done on long lines: imported-name qualification. A match longer than the overlap that straddles two windows is missed | `da_8_long_lines_are_matched_in_windows`, `windows_cover_the_line_with_overlap` (source.rs), `long_lines_are_read_in_windows` (source/dynamic.rs) | handled (DA-8, 2026-12-20; before, every rule skipped the line and nothing was counted) |
| C28 | File in a format AegisQ reads that does not parse, or not in full: certificate, PEM certificate or public key, Terraform file or state, `package.json`, `Cargo.toml`, `pyproject.toml`, a named KMS export | Incomplete | Coverage failure `unreadable`, with a warning | `coverage_conservation.rs` (aegisq-discovery) | handled (DA-9, 2026-12-22; before, some were in no counter and the gate passed) |
| C29 | PEM file with a block of a kind AegisQ does not decode (`CERTIFICATE REQUEST`, `X509 CRL`, `DH PARAMETERS`, `EC PUBLIC KEY`, PGP), or a bundle in which only some blocks decode | Incomplete | Counted as analysed | none | **open** |
| C30 | Java key store or PKCS#12 file on disk | Reported, as inside an archive | A binary file (declared exclusion); the same file in a JAR or image layer gives a finding | none | **open** (the recognition is in `binary/jar.rs`, a gated path) |

## Decision (C16)

The owner chose uncertainty records on 2026-12-20 (in session), over findings with new classification rows. Runtime-selected algorithms are counted and listed in the report's coverage as a third class beside failures and exclusions; the classification table, a G-CRYPTO path, is unchanged. The report schema changed additively (`coverage.uncertainties`, `coverage.runtime_selections`, both left out when empty).

An uncertainty record says that something was analysed and not resolved: what the call uses is unknown, never safe. It does not make the scan incomplete and does not trip `--fail-on`, because the call was read; a gate that passes says how many it did not evaluate. Whether a strict gate should fail on them (for example a `--fail-on-uncertain` flag) is left for the semantic discovery specification, which is to distinguish direct use, transitive use, configuration, advertised capability and unresolved dynamic selection.

Measured on the training corpus only (2026-12-20): 26 records, all in nimbus-jose-jwt (JCA `getInstance` with the JWS algorithm's JCA name) and jose (WebCrypto calls with the key's algorithm object), each read by the implementer as a real runtime selection; none in the other eight training packages or the seventeen AI-corpus packages. This is the implementer's reading, not an independent adjudication, and the holdout and independent sources were not scanned for it.

## Limits of this matrix

The probes are ones we could think of; an adversary may find others. The matrix covers `aegisq scan` on files and directories, not `scan --image` registry pulls, `probe` or KMS exports beyond what the shared code paths give them. It is a list of tests, not a proof that no other path to a misleading clean scan exists.
