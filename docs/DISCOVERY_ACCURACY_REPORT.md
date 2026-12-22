# Discovery accuracy report

Status: **proposed, agent-written, unreviewed.** It records what was measured on 2026-12-20 and what was found while measuring. It is not a security claim. A finding that the scanner reports is evidence that the named algorithm appears at that place; the absence of findings is not evidence that a system uses no vulnerable cryptography (see section 4).

This is step P1.1 (rerun both corpora at the current revision) and the first pass of P1.2 (why recall is low outside Rust) of [AEGISQ_TRUST_MASTER_ROADMAP.md](AEGISQ_TRUST_MASTER_ROADMAP.md).

## 1. Summary

- Both corpora were rerun at `d60854e` (1.1.0-dev). The cryptography corpus gives **exactly the figures recorded at 0.6.0-dev**: the Go, Python, Java, TypeScript, C# and Rust syntax analysis that landed since then changed no count on it. The roadmap called those figures stale; they are current, and they are low.
- Precision is high wherever there are enough findings to say so. Recall is not: 0.79 for Rust, 0.06 to 0.14 for the other training languages, and 0.11 (95% interval 0.05 to 0.24) on the 44-label holdout.
- Of the 264 training-split misses, 212 (80%) are algorithm names that appear outside any cryptographic API call: JOSE algorithm tables (`"RS256"`, `A128KW`), TLS cipher-suite constants, `ring` algorithm constants, enum and class constants. The rules match API call sites only. These are real uses of the algorithms, so they are misses for an inventory, not label errors.
- 37 misses are API calls the rules do not cover, most of them **verification** calls (`ecdsa.Verify`, `rsa.VerifyPSS`, `key.verify`) and HMAC and hash constructors. The rules cover the signing side of several APIs and not the verifying side.
- **Two coverage defects** (section 4, both fixed later on 2026-12-20; see the status there): a file in a language AegisQ has no rules for is counted as seen and then dropped without a counter, a warning or a mark in any report format; and vendored directories are pruned before they are counted. A directory of Swift and Elixir code that generates RSA-1024 keys scans as "0 findings" and passes `--fail-on low`.
- The AI corpus (experimental, UNREVIEWED) also matches its baseline: holdout precision 1.00, recall 0.86 (0.79 to 0.91); training recall 0.75.
- No proposed P1 target can be assessed. The holdout sets are small, and all labels were written by agent sessions of the same orchestrating session that wrote the rules, so they do not meet the gate's "labelled independently" condition (section 6).

## 2. Method

| Item | Value |
|---|---|
| Revision | `d60854e` on `dev/2.x` |
| Scanner | `aegisq` 1.1.0-dev, release profile, default features (`ast` on); for the AI corpus, also `experimental-ai` |
| Corpus | `tests/corpus/MANIFEST.toml` and `AI_MANIFEST.toml`, fetched with `cargo xtask corpus fetch`. Each archive was checked against its pinned SHA-256 and each extracted tree against its stamp |
| Commands | `cargo xtask corpus-eval --aegisq <bin> [--details]`, `cargo xtask corpus-eval-ai --aegisq <bin> [--details]` |
| Gate result | Both: "no regression from the baseline", exit 0 |
| Intervals | 95% Wilson score intervals, computed from the tp, fp and fn counts the eval prints |

Misses were classified from `--details`, which lists training-split misses only. **Holdout misses were not opened**, so that the holdout stays unused for tuning. The classification was made by an agent: regular expressions over the source line of each miss, then a reading of every line the expressions left unclassified (19) and of every line they put under "API call or type with no rule" for Python, Go, Java and Rust (32), which moved 7 lines to other causes. It is a triage, not a labelled result.

## 3. Results

### 3.1 Cryptography corpus

| Split | Language | Labels | TP | FP | FN | Precision (95% CI) | Recall (95% CI) |
|---|---|---:|---:|---:|---:|---|---|
| train | Rust | 217 | 172 | 0 | 45 | 1.000 (0.98–1.00) | 0.793 (0.73–0.84) |
| train | JavaScript | 107 | 11 | 0 | 96 | 1.000 (0.74–1.00) | 0.103 (0.06–0.17) |
| train | Python | 68 | 4 | 0 | 64 | 1.000 (0.51–1.00) | 0.059 (0.02–0.14) |
| train | Java | 34 | 4 | 0 | 30 | 1.000 (0.51–1.00) | 0.118 (0.05–0.27) |
| train | Go | 22 | 3 | 0 | 19 | 1.000 (0.44–1.00) | 0.136 (0.05–0.33) |
| train | TypeScript | 11 | 1 | 2 | 10 | 0.333 (0.06–0.79) | 0.091 (0.02–0.38) |
| train | all | 459 | 195 | 2 | 264 | 0.990 (0.96–1.00) | 0.425 (0.38–0.47) |
| holdout | Rust | 41 | 5 | 0 | 36 | 1.000 (0.57–1.00) | 0.122 (0.05–0.26) |
| holdout | JavaScript | 3 | 0 | 0 | 3 | – | 0.000 (0.00–0.56) |
| holdout | all | 44 | 5 | 0 | 39 | 1.000 (0.57–1.00) | 0.114 (0.05–0.24) |

There is no C#, C or C++ package, so there is no figure for those languages at all.

The two TypeScript false positives are the measurement effect the corpus README records: each finding is one or two lines above its label (`providers/bankid-no.ts` 143 against 145, `providers/line.ts` 92 against 93), so each pair counts as one false positive and one miss. The labels were left as written. Precision on TypeScript is therefore a statement about line attribution, from three findings, and says little.

### 3.2 AI corpus (experimental, UNREVIEWED)

| Split | By | Name | Labels | TP | FP | FN | Precision (95% CI) | Recall (95% CI) |
|---|---|---|---:|---:|---:|---:|---|---|
| holdout | kind | ai-sdk | 40 | 39 | 0 | 1 | 1.000 (0.91–1.00) | 0.975 (0.87–1.00) |
| holdout | kind | ai-model | 53 | 43 | 0 | 10 | 1.000 (0.92–1.00) | 0.811 (0.69–0.89) |
| holdout | kind | ai-endpoint | 21 | 16 | 0 | 5 | 1.000 (0.81–1.00) | 0.762 (0.55–0.89) |
| holdout | kind | agent-framework | 2 | 2 | 0 | 0 | 1.000 (0.34–1.00) | 1.000 (0.34–1.00) |
| holdout | kind | vector-db | 2 | 2 | 0 | 0 | 1.000 (0.34–1.00) | 1.000 (0.34–1.00) |
| holdout | all | all | 118 | 102 | 0 | 16 | 1.000 (0.96–1.00) | 0.864 (0.79–0.91) |
| train | kind | ai-sdk | 36 | 36 | 0 | 0 | 1.000 (0.90–1.00) | 1.000 (0.90–1.00) |
| train | kind | ai-endpoint | 26 | 18 | 0 | 8 | 1.000 (0.82–1.00) | 0.692 (0.50–0.83) |
| train | kind | ai-model | 18 | 6 | 1 | 12 | 0.857 (0.49–0.97) | 0.333 (0.16–0.56) |
| train | kind | agent-framework | 8 | 5 | 0 | 3 | 1.000 (0.57–1.00) | 0.625 (0.31–0.86) |
| train | kind | mcp-server | 2 | 1 | 0 | 1 | 1.000 (0.21–1.00) | 0.500 (0.09–0.91) |
| train | kind | vector-db | 5 | 5 | 0 | 0 | 1.000 (0.57–1.00) | 1.000 (0.57–1.00) |
| train | kind | ai-credential | 0 | 0 | 1 | 0 | 0.000 (0.00–0.79) | – |
| train | all | all | 95 | 71 | 2 | 24 | 0.973 (0.91–0.99) | 0.747 (0.65–0.82) |

By language, holdout recall runs from 0.69 (Go, 13 labels) to 1.00 (TypeScript, 7 labels); every per-language holdout row has 31 labels or fewer. The training `ai-credential` false positive is a placeholder in a docstring (`export OPENAI_API_KEY="your-api-key"` in a usage example). The training `ai-model` misses are mostly model-name constants in Go and Rust provider tables, the same shape as the cryptography corpus's identifier misses.

### 3.3 Why the cryptography corpus misses (training split, 264 misses)

| Cause | Rust | JavaScript | Python | Java | Go | TypeScript | All |
|---|---:|---:|---:|---:|---:|---:|---:|
| Algorithm identifier outside an API call | 37 | 81 | 46 | 27 | 13 | 8 | **212** |
| API call or type with no rule | 2 | 10 | 16 | 1 | 6 | 2 | **37** |
| Analysis limit (wrapper, import alias, default value) | 3 | 5 | 2 | 2 | 0 | 0 | **12** |
| Label question (a bench function name) | 3 | 0 | 0 | 0 | 0 | 0 | **3** |
| Total | 45 | 96 | 64 | 30 | 19 | 10 | 264 |

**Identifiers outside a call (212).** Examples: `HS256: hmac(256)` and `"ECDH-ES+A128KW": ecdh(...)` in jose's algorithm tables; `SigningMethodES256 = &SigningMethodECDSA{"ES256", ...}` in golang-jwt; `alg.equals(JWSAlgorithm.ES256)` in nimbus-jose-jwt; `"ES384": ECAlgorithm(...)` and `"kty": "RSA"` in PyJWT; `&PKCS_ECDSA_P256_SHA256` in rcgen; `tls12::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` in rustls. The rules are written for API call sites (`source.rs`: "regular-expression rules over cryptographic API call sites"), so none of these can match, and no syntax analysis changes that. They are nonetheless where these libraries decide which algorithm runs, and a migration inventory needs them. Matching them needs a vocabulary of algorithm identifiers per ecosystem (JOSE, TLS suites, SSH, X.509 OIDs, library constants) with precision controls, because the same strings occur in messages and documentation.

**Status (2026-12-20, after this report): rules added** for every call listed below except where noted: Go `ecdsa.Verify`/`VerifyASN1`, `ed25519.Verify`, `rsa.VerifyPKCS1v15`/`VerifyPSS` and `hmac.New` (with its hash when it is a `crypto/*` constructor); Python `padding.PSS` and `padding.PKCS1v15` (which also cover `key.sign` and `key.verify` with them), `Ed448`/`X448` key types, `hmac.new`/`hmac.digest`, and `hashlib.*` and `hashes.*` used as values; `ring`'s `EcdsaKeyPair`, `RsaKeyPair` and `Ed25519KeyPair`; node `pbkdf2`/`pbkdf2Sync` and node-forge `hmac.create`; JCA `Cipher.unwrap(..., "AES", Cipher.SECRET_KEY)`. On the training split this takes the cryptography corpus from 195 to 228 of 459 labels (recall 0.425 to 0.497), with precision 0.990 to 0.991 (the two false positives are the TypeScript line offsets of before). Go rises from 3 to 9 of 22, Python from 4 to 20 of 68, JavaScript from 11 to 17 of 107, Rust from 172 to 176 of 217, Java from 4 to 5 of 34. The holdout split is unchanged (5 of 44): its misses were not opened, and these rules were written from the training split, so this is not evidence of better recall on unseen code. Seven of the 37 counted here stay missed, because the triage put them in the wrong bucket: two bare `ECDSA(...)` calls after `from ... import ECDSA` and rcgen's `ecdsa_from_pkcs8` helper are analysis limits, and four are `"Ed448"` and `"Ed25519"` string comparisons, identifiers outside a call. Not added: generic `key.sign(`/`key.verify(` without a padding argument (the receiver's type is unknown), WebCrypto option bags beyond the existing rule, and the other node-forge constructors. While adding them, DA-4 below was found.

**DA-4. `sha384` is classified as "SHA3-84".** The name classifier (`hash_in` in `crates/aegisq-core/src/algorithm.rs`) tests for `sha3` before SHA-2, and `"sha384"` contains `"sha3"`, so `sha384`, `SHA384` and `hmac-sha384` become a 42-bit "SHA3-84". `sha-384`, `SHA-384` and `sha2-384` are classified correctly. The existing rules `py.hashlib` (`hashlib.sha384(`), `py.crypto.hashes` (`hashes.SHA384(`) and any rule that passes such a name through are affected; the status is still `quantum-resistant`, but the name, family and bit strength are wrong, so the finding does not join a SHA-384 label or policy rule. The new rules avoid it by building `sha-<bits>`. The fix belongs in the classifier and changes `crates/aegisq-core/tests/snapshots/classification.txt`, a G-CRYPTO path, so it waits for the owner's go-ahead and that gate's review; it is not made here. **Status (2026-12-20): fixed with the owner's go-ahead. Human cryptographic review is still pending.**
- `sha3` now names SHA-3 only when a non-digit follows it, or a SHA-3 size written without a separator (`sha3256`).
- `sha384`, `SHA384`, `hmac-sha384` and `HmacSHA384` now classify as SHA-384 and HMAC-SHA-384. Before, they classified as `SHA3-84` and `HMAC-SHA3-84`.
- The snapshot pins these inputs, and the change is listed under "Pending classification changes" in [REVIEW_STATUS.md](REVIEW_STATUS.md).
- The corpus scores are unchanged: the new rules already avoided the name, and no label depended on it.

**Status (2026-12-20, step 3 of section 7): identifier vocabulary added.** A new rule table, `crates/aegisq-discovery/src/source/vocab.rs`, matches algorithm identifiers outside API calls, written from the training split only (the holdout sources were not opened):

- JOSE: JWS `alg` values (`HS256` to `PS512`, `ES256`, `ES256K`, `ES384`, `ES512`, PyJWT's `ES521`, `EdDSA`, `Ed25519`, `Ed448`, `ML-DSA-44/65/87`); JWE `A128KW` to `A256KW`, `A128GCMKW` to `A256GCMKW`, `A128GCM` to `A256GCM`, `A128CBC-HS256` to `A256CBC-HS512`, `ECDH-ES` and `ECDH-ES+AxxxKW` (ECDH and the AES key wrap), `PBES2-HSxxx+AxxxKW` (PBKDF2 and the key wrap), `RSA-OAEP`, `RSA-OAEP-256/384/512` and `RSA1_5`; `kty` compared with or set to `"RSA"`; the PKCE method `S256` on a line that names `code_challenge_method`.
- Typed constants: nimbus `JWSAlgorithm.X` (and the same names on `AlgorithmIdentifiers`, `SignatureAlgorithm`, `SecurityAlgorithms`), golang-jwt `SigningMethodX`, rcgen `PKCS_*` signature constants, `::ED25519`, `::ED448` and `::ECDSA_P*_SHA*` in Rust, Java `final String X = "SHA-256"` and `final String X = "RSA/ECB/OAEPWith...Padding"` (RSA, size unknown).
- SSH names (`ssh-rsa` as RSA without implying its SHA-1 signature, `ssh-ed25519`, `rsa-sha2-256/512`, `ecdsa-sha2-nistp256/384/521`, `aes128-cbc` to `aes256-ctr`) and TLS cipher-suite names (`TLS_..._SHA256`, `TLS13_...`), as identifiers or as a whole string literal.

Precision design. An identifier in a string is not always a use, so: a token in a string must be the whole literal (`"HS256"`, never `"HS256 is not allowed"` or a template string that quotes `"HS256"`), checked against the syntax analysis's literal ranges, not only the regular expression; a bare token must be an object key or a qualified constant; curve names (`P-256`, `SECP256R1`, `Curve.P_256`) are left out because they name ECDH and ECDSA alike, and so are `kty` values `EC` and `OKP`. Only these rules may start a match at a string literal's opening quote; comments, documentation comments and Python docstrings never match. A line of an option bag that the syntax analysis renders as one logical line does not report again a family the bag already reported. Rust string literals are not read: Rust names algorithms through types and constants (which are matched), and the existing self-scan test showed this repository's own Rust test fixtures (`identify_all("Ed25519")`) as false positives when they were. JWE names the classifier does not know (`A128KW`, `A128GCM`) are mapped through `aes-<bits>-kw` and similar names in the discovery rule, so the G-CRYPTO classifier is not changed. Negative controls (`source::vocab::tests`, `examples/syntax-cases/js/jose.mjs:25`): tokens inside longer strings and template strings, longer identifiers (`HS256X`), suite names with a suffix, `ssh-rsa-cert`, `kty: ["RSA"]` in a key-descriptor table, curve names, and tokens in comments and docstrings.

Result on the training split: **412 of 459 labels (recall 0.497 to 0.898), precision 0.991 to 0.995**; the two false positives left are the TypeScript line offsets of before (a `js.jose` match reported at the start of an option bag, not at the property's line; the vocabulary does not report the property's line again, so those two labels stay missed). JavaScript rises from 17 to 85 of 107, Python from 20 to 54 of 68, Java from 5 to 31 of 34, Go from 9 to 22 of 22, Rust from 176 to 213 of 217, TypeScript from 1 to 7 of 11; no language lost precision. **The holdout split is unchanged (5 of 44).** These rules name the vocabularies of the training libraries, and that the holdout did not move is a warning that the training figure overstates recall on code that uses other libraries and other spellings. For the record: an intermediate version that also read Rust string literals scored 12 of 44 on the holdout with no false positive there; it was dropped for the self-scan false positives above, not for its holdout score, and the holdout sources were not opened. Two other intermediate faults were found by the corpus and the syntax cases and fixed before the baseline was written: the `kty` rule matched a key-descriptor table (`kty: ["RSA"]`), and a token quoted inside a template string matched. The remaining 47 training misses are the analysis limits and label questions below, curve names, Ed448 in conditional expressions, node-forge helpers and the two option-bag lines.

**DA-5. An OAEP digest size is read as the RSA key size.** Found while adding the Java constant rule: `Cipher.getInstance("RSA/ECB/OAEPWithSHA-512AndMGF1Padding")` (existing rule `jvm.cipher`) is reported as `RSA-512`, because the name classifier takes the first number in the transformation as the modulus size. The finding then reads as a 512-bit RSA key, which is a wrong and alarming classification for code that may use any key size. The new constant rule avoids it by naming RSA without a size. The fix belongs in the classifier (`crates/aegisq-core/src/algorithm.rs`) and changes `crates/aegisq-core/tests/snapshots/classification.txt`, a G-CRYPTO path, so it waits for the owner's go-ahead and that gate's review; it is not made here. **Status (2026-12-20): fixed with the owner's go-ahead. Human cryptographic review is still pending.** The same defect turned `RSA-SHA512` (Node.js `createSign`) into `RSA-512`. A number is now an RSA key size only when it follows `rsa` directly or after one separator; both names now classify as RSA with the size unknown. The snapshot pins eleven RSA inputs, and the change is listed under "Pending classification changes" in [REVIEW_STATUS.md](REVIEW_STATUS.md).

**API calls with no rule (37).**
- Verification is not covered where signing is: Go `ecdsa.Verify`, `ed25519.Verify`, `rsa.VerifyPKCS1v15`, `rsa.VerifyPSS`; Python `key.verify(..., padding.PKCS1v15(), ...)`. An inventory that sees a signer and not its verifiers understates what a signature migration breaks.
- HMAC and hash constructors: Go `hmac.New`, Python `hmac.new`, `hashlib.sha256` used as a value, `hashes.SHA256` referenced without a call.
- Python `padding.PSS(`, `Ed448PublicKey` and `Ed448PrivateKey`.
- `ring` key-pair types (`EcdsaKeyPair::generate_pkcs8`, `RsaKeyPair::generate`).
- node-forge (`forge.hmac.create`, `forge.aes.createEncryptionCipher`, `forge.pki.encryptRsaPrivateKey`, `forge.kem.rsa.create`), WebCrypto algorithm names in option bags (`{ name: "PBKDF2" }`) and `hkdf(...)` with its digest argument.

**Analysis limits (12).** Calls to same-file helpers that are not single-parameter pass-through wrappers (node-forge `_sha1`, nimbus `AlgorithmParametersHelper.getInstance("OAEP", ...)`, rcgen `ecdsa_from_pkcs8`), a value chosen by a conditional (`let rsa_key_pair_from = if is_pkcs8 { ... }`), an imported name used without its module prefix (`ECDSA(self.hash_alg())` after `from ... import ECDSA`, where the rule expects `ec.ECDSA(`), and a key size given as a default (`options?.modulusLength ?? 2048`).

**Label questions (3).** rustls labels three benchmark function names (`fn bench_x25519`, `fn bench_ecdh_p256`, `fn bench_ecdh_p384`). The labelling rules exclude test names and helper-function names. Whether these labels stand is for an independent labeller to decide; they were not changed.

**What this says about the syntax analysis.** It does what it was built for, on what the rules match: multi-line calls, same-file constants, and no matches in strings or comments (no false positive among the 194 training findings outside TypeScript, whose two are line offsets). The corpus shows that the limit on recall is what the rules try to match, not how they match it.

## 4. Coverage: incomplete scans that read as clean

Measured at `d60854e` with the release binary.

**Status (2026-12-20, after this report): DA-1, DA-2 and DA-3 fixed** as the proposal below describes. Every skip is counted in `stats`, every scan report carries `coverage` in JSON, CBOM, SARIF, text and Markdown (the declared scope, the coverage failures that make a scan incomplete and its evidence `inconclusive`, the declared scope exclusions, and the gate), and the Markdown limitations name every parsed language. The owner then decided (same day) that `--fail-on` implies `--fail-on-incomplete`, with `--allow-incomplete` as an advisory override that never changes the reported coverage (docs/MIGRATING.md). See [THREAT_MODEL.md](THREAT_MODEL.md) T46 for the tests and the residual risk. The measurements below are kept as they were taken.

**DA-1. Files in unsupported languages are dropped silently.** A directory holding `x.swift` (CryptoKit P-256) and `m.ex` (`:crypto.generate_key(:rsa, {1024, 65537})`) gives:

- text: "0 findings ... No findings at or above 'low'.";
- `--fail-on low`: exit 0;
- JSON `stats`: `files_seen: 2, files_scanned: 0`, with every `skipped_*` counter 0 and `warnings: []`;
- SARIF: no results, and no `invocations` or notes in the run;
- Markdown: no mention of the two files.

The only trace is the difference between `files_seen` and `files_scanned` in JSON, which no output names or explains. A reader, or a CI gate built on `--fail-on`, cannot tell this result from a scan that analysed both files and found nothing. This is exactly what P1 says must not happen ("Do not treat incomplete scans or unknown assets as safe").

**DA-2. Vendored and dependency directories are pruned uncounted.** With `node_modules/`, `vendor/`, `.hidden/` and `src/` each holding the same RSA-1024 Python file, the scan reports `src/` and `.hidden/`. The other two are absent from every count (`files_seen: 2`, `skipped_excluded: 0`) and from every message. Skipping vendored code by default is documented in `--help` (`--include-vendored`). Not saying in the report that it happened, or how much was skipped, is the defect: a vendored copy of a cryptographic library is as much an inventory item as the code that calls it.

**DA-3. The Markdown limitations text is out of date.** It says "Python, Java and Go are also parsed ...; other languages use line rules only". TypeScript and JavaScript, C# and Rust are parsed as well. It also gives no list of what this scan could not analyse.

**DA-6 (found and fixed 2026-12-20, after this report). Content inside archives, image layers and executables that is not analysed left the scan complete.** A tar holding `big.py`, a 3 MiB Python file starting with `rsa.generate_private_key(..., key_size=1024)`, gave 0 findings, `coverage.complete: true`, `evidence_status: complete-for-declared-scope`, and exit 0 under `--fail-on low`, with one warning ("1 members over the 2097152-byte text cap were not scanned"). The same file on disk is a `too-large` coverage failure. A tar holding `x.swift` was worse: no warning and no count, because an archive member's statistics were discarded after each member, although `stats.unsupported_languages` was documented to count members. The same held for encrypted zip members, members over the artefact cap, skipped image layers and manifests, nesting past the depth cap, walks stopped by the entry, byte or ratio limits, and partly read executables. **Fix:** every reader now counts what it did not analyse when it warns about it (`binary::Session::not_analysed`, `archive::Warnings::skip`, counted in full past the per-archive warning cap), into `stats.artefact_parts_not_analysed` and the coverage failure `artefact-content`; a member's unsupported-language and syntax-fallback counts are added to the scan's. Two warnings stay uncounted because nothing is left out: a manifest that does not match its digest (followed, its layers labelled unverified) and an OCI layout read as a plain tar. Both reproductions now exit 1 under `--fail-on` with `inconclusive` evidence. The readers are G-SEC-gated paths, so the change adds review debt ([REVIEW_STATUS.md](REVIEW_STATUS.md)). No finding changes, so no corpus figure does: the fix changes what a scan says it covered, not what it finds.

**DA-7 (found and fixed 2026-12-20). An adversarial pass over every path to a clean result** ([COMPLETENESS_MATRIX.md](COMPLETENESS_MATRIX.md)) probed ten inputs holding RSA-1024 or MD5 with the release binary; nine read as clean (0 findings, `complete: true`): an extensionless Python script with a `#!` line, a UTF-16 C# file, `.tar.xz`, `.tar.bz2`, zstd, a single-file `.gz`, a Jupyter notebook, an empty directory and a documentation-only directory. **Fix:** `#!` lines choose the rules for extensionless files; UTF-16 with a byte-order mark is decoded; notebooks' code cells are scanned at the notebook's own lines; archives in formats AegisQ does not read are the coverage failure `unread-archive`; a scan that analysed no file is the coverage failure `nothing-analysed`. All ten probes now either find the algorithm or report an incomplete scan. Corpus figures are unchanged (no corpus package holds such a file in a scoped path). A further probe, cryptographic calls whose algorithm is chosen at runtime (`hashlib.new(name)`, `Cipher.getInstance(alg)`, `crypto.createHash(a)`), gives no finding and a complete scan; reporting them needs an owner decision (matrix C16). The changed code is in `lib.rs` and a new `notebook.rs`, neither a gated path.

**C16 (decided and fixed 2026-12-20).** The owner chose uncertainty records over findings. A call that selects its algorithm from an unresolved value is now listed in `coverage.uncertainties` and `coverage.runtime_selections`, never as a finding (the classification table is unchanged) and never as a coverage failure (the call was read); a line where the rules or the syntax analysis resolved the argument has a finding instead. On the training corpus the records are 26 calls in nimbus-jose-jwt and jose, all read by the implementer as real runtime selections (not independently adjudicated); the first draft also matched Auth.js's own `createHash(message)` helper and methods named `generateKey` on other objects, which the final patterns exclude by requiring the `crypto` module (directly or through an import) and by reading the argument that selects the algorithm for each API. Corpus recall and precision, which count findings, are unchanged. The code is in a new `source/dynamic.rs`, `lib.rs` and the report crate, none a gated path.

**DA-8 (found and fixed 2026-12-20). Long lines.** While listing every analysis bound for [SEMANTIC_DISCOVERY_SPEC.md](SEMANTIC_DISCOVERY_SPEC.md), a probe showed that a source line over 2000 bytes was skipped by every rule without a trace: `crypto.createHash("md5")` on a 3257-byte line gave 0 findings and `complete: true`. Minified bundles are such lines. **Fix:** long lines are matched in overlapping 2000-byte windows (400 bytes of overlap) by the line rules and the runtime-selection patterns, comments and strings inert as before, with the match excerpted as evidence (`source.rs`, not a gated path). Training corpus: 14 new findings, all real uses in node-forge's `dist/forge.min.js` and `dist/forge.all.min.js`, outside the scored paths; recall, precision and holdout unchanged. A 2 MB single-line file scans in 0.92 s against 0.89 s before. Residual: imported names are not qualified on long lines, and helper following still skips them.

**DA-9 (found and fixed 2026-12-22). Files AegisQ reads but could not parse.** Writing the coverage conservation test ([FORMAL_VERIFICATION_PLAN.md](FORMAL_VERIFICATION_PLAN.md) F-5) showed files that no counter held, or that counted as analysed or out of scope although their reader gave up. A clean `a.py` beside a `junk.crt` that is no certificate gave `Gate: passed for the declared scope` and exit 0 under `--fail-on low`.

| File | Before |
|---|---|
| `.der`, `.cer`, `.crt`, `.cert` that is not a certificate (a DER private key, for example) | In no counter, no warning |
| Terraform state that does not parse, with `--include-tfstate` | In no counter, a warning |
| Terraform state in another format version | Analysed, a warning |
| `.tf` that does not parse | Out of scope (`not-recognised`), a warning |
| `package.json`, `Cargo.toml` or `pyproject.toml` that does not parse | Analysed, no warning |
| PEM file whose certificate or public key does not decode | Analysed, no warning |
| `--kms-export` file that is not an export | In no counter outside the tree, `not-recognised` in it; a warning |
| More than 10,000 key resources or keys in one file | Analysed, a warning |

**Fix:** each is now the coverage failure `unreadable`, with a warning, on disk and in archives. A `package.json` that starts with a byte-order mark is now read, as npm does; that can add findings. The changed code is in `lib.rs` and `deps.rs`, neither a gated path. Of the gaps found on the way, C29 (PEM blocks that are not decoded), C30 (key stores on disk), C31 (class files on disk), C32 (`ssh-rsa` keys that do not decode) and C33 (OpenSSH certificates and unknown SSH key types) were handled the same day. Corpus gates rerun at `e25a0d3` on 2026-12-22: no regression from either baseline (`cargo xtask corpus-eval` and `corpus-eval-ai`); holdout recall is still 0.114, with 5 of 44 labels found.

**Not checked here, and needed before P1 step 5 is closed:** archives and container layers that are skipped or partly read; files over the size cap and binaries (these are counted in `skipped_too_large` and `skipped_binary`, but no text output mentions them); syntax-analysis fallbacks (`syntax_fallbacks`); unreadable files and permission errors; and files excluded by `--exclude`.

**Proposed change (P1 step 5, not built).** Make incompleteness part of every result:

1. Count each skip by reason, unsupported language and pruned directories included, and list the languages that were skipped with their file counts.
2. Put a `complete: false` flag with the reasons in JSON and CBOM, a run-level note in SARIF, and a banner above the findings in text and Markdown ("N files were not analysed: ...").
3. Add a flag so that an incomplete scan fails a CI gate (for example `--fail-on-incomplete`), and decide whether it should be the default when `--fail-on` is given. That decision changes the CLI's behaviour under the stability contract, so it belongs to the owner. (Built as `--fail-on-incomplete`; on 2026-12-20 the owner made it implied by `--fail-on`, with `--allow-incomplete` for advisory runs.)

## 5. What the numbers do not show

- **No absolute recall for real systems.** The corpus is 12 packages, chosen for dense cryptographic vocabulary, and only scoped files count. Findings outside them are neither credited nor penalised.
- **Precision of 1.00 is not a precision guarantee.** It means none of the 194 training findings outside TypeScript fell on an unlabelled line of a scoped file. Negative controls are few: one scoped file with no labels.
- **Config, certificates, keys, dependency manifests, binaries, KMS exports and container images** are not in either corpus, so they have no accuracy figure.
- **Critical-risk patterns** (classically broken algorithms and short keys) are not a separate split, so the roadmap's 95% recall target for them cannot be measured from this corpus.

## 6. Against the proposed P1 targets

| Proposed target | Can it be assessed now? |
|---|---|
| Precision at least 98% on supported patterns | No. Holdout precision rests on 5 findings (lower bound 0.57). |
| Recall at least 90% on supported cryptographic patterns | No, and the observed holdout recall (0.11) is far below it. It also depends on what "supported" means: by the rules' own scope (API call sites) most misses are unsupported patterns, by an inventory's scope they are misses. This report counts them as misses. |
| Recall at least 95% on critical-risk patterns and the AI inventory | No. There is no critical-risk split; AI holdout recall is 0.86 (0.79 to 0.91). |
| Gate: targets count only on a held-out set labelled independently | Not met. All labels, holdout included, were written by agent sessions run by the orchestrating session that also ran the rule-writing agents (corpus README, "Labelling method"). Separate agent contexts are not independent human labelling. |

## 7. Next steps (P1)

In the order they would raise accuracy most per unit of work, and each subject to the corpus gate (no language may lose precision or recall):

1. **DA-1 and DA-2** (section 4): make every skip counted and visible, and incompleteness able to fail CI. This changes no recall figure, but it is the difference between "nothing found" and "nothing looked at". Done 2026-12-20, except the owner's decision on the flag's default.
2. **Verification-side and constructor rules** (section 3.3): Go `Verify*` and `hmac.New`, Python `verify`, `hmac.new`, `hashlib.*`, `padding.PSS`, Ed448, `ring` key-pair types, node-forge. These are ordinary API patterns of the kind the rules already handle. Done 2026-12-20 (section 3.3 status); DA-4 found and open.
3. **Algorithm-identifier vocabulary**, starting with JOSE (`RS256` to `EdDSA`, `A128KW`, `ECDH-ES`, `PBES2`) and TLS cipher-suite names: 212 of 264 training misses. This needs its own precision design (an identifier in a string is not always a use), and its own negative controls. Done 2026-12-20 for JOSE, SSH, TLS suite names and Rust and Java constants (section 3.3 status): training recall 0.898, precision 0.995, holdout unchanged. Curve names are left out by design. DA-5 found and fixed the same day, review pending.
4. **Independent labels.** New packages, a C# and a C or C++ package first, labelled by a person who has not written rules, in the three splits the roadmap lists. Until then no target in section 6 can be claimed. Prepared 2026-12-20, not done: `tests/corpus/independent/` pins minisign (held out) and libssh2 (calibration), both C, from Debian source packages; the tooling accepts C and a calibration split; [LABELLING.md](../tests/corpus/independent/LABELLING.md) states who may label and how. No label is written: an agent session that writes rules cannot write them, and the labeller and the record of their independence are the owner's to arrange. C# is still missing (no reachable source archive).
5. **Cross-file analysis** (imports, helpers in other files), after the above, as the roadmap's step 4 orders it. Started 2026-12-20 with **step 5a, imported-name resolution** (`crates/aegisq-discovery/src/source/imports.rs`): a name a Python, JavaScript/TypeScript or Rust file imports from a module (`from cryptography.hazmat.primitives.asymmetric.ec import ECDSA`, `use ring::agreement::X25519`, `const { createHash } = require("crypto")`) is matched as if written with the module's last path segment in front (`ec.ECDSA(`), and module aliases (`import hashlib as hl`, `import * as c from "crypto"`) are replaced by that segment. A match counts only if it starts in the inserted qualifier, and is accepted or rejected (comment, string literal) as the name it qualifies; findings keep the line as written as evidence and name the import in a note. Training recall 0.898 to 0.902 (414 of 459; Python 54 to 56), precision unchanged at 0.995; holdout unchanged (5 of 44). The source engine is not a G-SEC-gated path, so this adds no review debt. Of the 45 training misses left, the agent triage puts 4 on helpers defined in other files (nimbus `CipherHelper`/`AlgorithmParametersHelper`, rcgen `ecdsa_from_pkcs8`), which is **step 5b**, and most of the rest on value tables and data-flow through variables (jose `dist/webapi`, node-forge helpers, JWK `crv`/`kty` strings), which no step of section 7 addresses yet. Curve-class references (`SECP256R1()` alone) stay unmatched: a curve names ECDH and ECDSA alike.

   **Step 5b, helper following** (2026-12-20, behind the non-default `experimental-helpers` feature; `crates/aegisq-discovery/src/source/helpers.rs`). A bare call of a function whose body holds findings of at most four algorithms is reported at the call, one level deep: in the same file, and in another file when that file imports the name from a module named like the helper's file (`use crate::ring_like::ecdsa_from_pkcs8`; a name defined in two such files is not followed). Three exclusions came from the first training run, which had 12 new false positives: calls inside a function of the same name (recursion, Java overloads), bodies whose only findings are identifier vocabulary (name tables such as `resolveAlgorithm`), and call lines that already report an algorithm themselves. With them, training recall is 0.915 (420 of 459) with the feature against 0.902 without; holdout unchanged (5 of 44). The two remaining new false positives, authjs `csrf-token.ts:35` and `:51` (`createHash(...)`, a helper whose body is `crypto.subtle.digest("SHA-256")`), are not tool errors but a labelling disagreement: node-forge and rcgen label helper calls as uses, authjs does not. The owner decided on 2026-12-20 that **such calls are uses**, with conditions: the definition of direct and transitive uses is written down ([tests/corpus/README.md](../tests/corpus/README.md), "Direct and transitive uses"); a labeller independent of the rule writers adjudicates the authjs calls and applies the definition to the whole corpus, as corpus version 2; version 1 and its results are kept ([tests/corpus/versions/v1/](../tests/corpus/versions/v1/)); and helper following is enabled by default only once version 2 passes every gate. No label was changed by the session that wrote the rules. The default build, and so the CI gate, is unchanged. The change edits two G-SEC-gated files, `ast/mod.rs` (the analysis now lists the file's function definitions, `Analysis::functions`) and `ast/wrappers.rs` (`name_and_body`, read-only access to the definition parts it already parsed); both add review debt, recorded in [REVIEW_STATUS.md](REVIEW_STATUS.md).

The report itself changed no code, label or baseline; the DA-1 to DA-3 fixes came after it and change no corpus figure. The two corpus baselines remain as committed.
