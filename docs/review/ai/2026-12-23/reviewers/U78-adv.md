# U78-adv: adversary (G-SEC), external providers / vectors / diff / CBOM input

Black-box runs used `$S/bin/aegisq-all`; I did not rebuild it, so its match to the pinned tree is assumed. "Reproduced" = seen in a CLI run.

## Read
| file | SHA-256 | lines |
|---|---|---|
| crates/aegisq-bench/src/acvp.rs | 305dde2788b0be2bb72468a9855d0e854197d5b45f974536449189a62b8fdcf3 | 145, all |
| crates/aegisq-bench/src/providers/external.rs | e391b849d6773c988004fc9c284926983cdfead60f18fa60e18cdf8630f42cab | 633, all |
| crates/aegisq-report/src/diff.rs | 610be2c883c0706c98299069ddc92c400150dd8426cf115a6b442dce6a062853 | 960; all non-test code, the unit tests only in part |
| crates/aegisq-report/src/cbom_in.rs | cf3a15ccc83c68121fafc6587238a24e7409e872d1e93b130089966b2b1c6423 | 699, all |

Followed in part: bench lib.rs, kat/*, text.rs; cli cmd/{bench,diff,policy,mod}.rs; policy risk.rs; core finding.rs; docs THREAT_MODEL T3/T19/T27/T29, PROVIDER_PROTOCOL, POLICY.

## Verdicts
| path | verdict | reason |
|---|---|---|
| acvp.rs (with load_dir / kat) | CHANGES REQUESTED | a manifest-listed set may be missing or emptied and the run passes silently (1); 2, 11, 12 |
| providers/external.rs | APPROVE | no wrong answer passed, no hang or flood got past the deadline; low items 10, 13 |
| diff.rs | CHANGES REQUESTED | a new finding is hidden by suppressing an older one (3); raw terminal escapes (9) |
| cbom_in.rs | CHANGES REQUESTED | vulnerable assets read as safe or dropped without a note (4, 5, 6); memory amplification (7); wrong-type echo (8) |

## Findings
### U78-adv-1 MANIFEST.json does not detect a missing or emptied vector set. Medium. Reproduced
bench/src/lib.rs, `load_dir` (files without the text `"testGroups"` are skipped before `check_listed`; manifest entries are never checked for presence).
- Input: the shipped MANIFEST.json (8 sets) plus only ML-KEM-keyGen-FIPS203.json. Also: manifest lists a and b, b.json is `{}`.
- Observed: `9 passed, 0 failed`, exit 0, no warning (manifest_checked = true).
- Expected: exit 2 naming the missing sets. Without a manifest, a zero-byte b.json, one cut before `testGroups`, or one with the key misspelt or escaped is also skipped without being named.
- Fix: require every manifest entry to have been loaded; name each skipped *.json file.

### U78-adv-2 A set can be wholly skipped or run as the wrong variant and exit 0. Low. Reproduced
- kat/mlkem.rs `other => Skip`: encapDecap with `function:"Decapsulation"` in every group, beside a good set: 9 passed, 36 skipped, exit 0. check_runnable says it refuses such sets, but looks only at algorithm and mode.
- kat/mldsa.rs `c.text("hashAlg")`: a `preHash` group with `hashAlg` removed runs as pure ML-DSA. Three negative sigVer cases gave `3 passed`, exit 0; the intact set is skipped (exit 2). SLH-DSA reports an error here. Contradicts the comment "never a default (AQ-15)".
- Fix: refuse unknown functions and a preHash case without hashAlg.

### U78-adv-3 Suppressing an old finding hides a new identical one from `--fail-on-new`. Medium. Reproduced with two real scans
policy/src/risk.rs:86 `assign_fingerprints` (ordinal by line, suppression ignored); diff.rs:519-535.
- before a.py: `old=hashlib.md5(b"x")`
- after a.py: `new=hashlib.md5(b"password")` inserted above; the old line gets `# aegisq:ignore legacy checksum`
- Observed: `diff --fail-on-new info` exits 0: new 0, suppressed 1, unchanged 1. a.py:2 is not listed.
- Expected: one new active finding. `scan --fail-on low` on the later tree exits 1.
- Fix: within one identity key, when the after side has new suppressions and the active count did not fall by as many, report the surplus active finding as new.
- Related, also exit 0 and "unchanged": same fingerprint and priority but status going hybrid -> quantum-vulnerable (crafted native pair and crafted AegisQ CBOM pair), though "need action" goes 0 -> 1. diff.rs:530-532 compares priority only.

### U78-adv-4 Best-effort CBOM: vulnerable algorithm counted as quantum-resistant or hybrid. Medium. Reproduced
All give priority info, `diff --fail-on-new low` exit 0 and policy check exit 0 with a rule denying quantum-vulnerable/classically-broken and the RSA/EC/DH families.
- a. cbom_in.rs:311-329: only recognised parts of a name count. `ElGamal-SHA256`, `SM2-with-SHA256`, `ECIES-AES256-GCM` become quantum-resistant; bare `ElGamal`, `SM2`, `ECIES` are unknown/low. `aegisq classify` has the same gap.
- b. cbom_in.rs:316: an exact name match discards the OID candidates. Name `ML-KEM-768`, `AES-256-GCM` or `SHA-256` with oid 1.2.840.113549.1.1.1 (rsaEncryption) is safe. The comment promises the worst status.
- c. cbom_in.rs:367-373 with risk.rs `effective_status`: a certificate signed with ML-DSA-65 whose `subjectPublicKeyRef` dangles or names the RSA-2048 algorithm component directly is quantum-resistant and counts in pq_safe. Control through a key component: high, exit 1.
- d. cbom_in.rs:427-435: a protocol with cryptoRefArray [RC4, ML-KEM-768] is hybrid/info; RC4 is ignored. Protocol `version` and `cipherSuites[].algorithms` are not read (TLS 1.0 with an RSA/RC4 suite is unknown/low, policy exit 0).
- Fix: take the worst of name, OID and refs; make unresolved refs and unrecognised name parts at best unknown; consider every referenced algorithm.

### U78-adv-5 CBOM with AegisQ identities: other assets dropped with no note. Medium. Reproduced
cbom_in.rs:486-498: a component with neither identity nor occurrences adds to no count.
- Input: AES-256-GCM with a valid aegisq:occurrenceIdentity, plus RSA-1024 and a private key, both without `evidence`.
- Observed: diff and policy check exit 0; stderr empty. The best-effort path at least prints a note.
- Fix: note every unreported cryptographic asset that no identified component references.

### U78-adv-6 A private-key component is not always a violation. Medium. Reproduced
cbom_in.rs:441, 568-571. Contradicts T27 ("in any CBOM ... always a policy violation") and POLICY.md.
- `type:"private-key"` without `evidence.occurrences`: policy check exit 0, only a generic "without evidence.occurrences" note.
- `type:"Private-Key"` or `"privateKey"`, with occurrences: exit 0, counted as "a kind AegisQ does not report".
- Likewise assetType `"Algorithm"` or `"algorithm "` on RSA-2048: exit 0, with the misleading note "(secret keys, nonces and other related material)". Components under `metadata.component` are ignored with no note.
- Fix: report a private key without a location; refuse unknown assetType and material-type labels.

### U78-adv-7 About 8 KB of memory per 3-byte occurrence. Medium. Reproduced
cbom_in.rs:525 and 574-578 clone the whole asset per occurrence, with no cap on findings.
- Input: one certificate component with five 1024-character fields and `"occurrences":[{},{},...]`.
- Peak memory for diff: 20k = 176 MB; 100k = 815 MB; 400k (1.2 MB file) = 3.2 GB. 1M (3.0 MB file) aborts (exit 134) under `ulimit -v 6000000`, in diff and policy check. Growth is linear, so a 32 MiB file would need tens of GB (extrapolated, not run).
- Fix: cap occurrences/findings, or share the asset (Arc).

### U78-adv-8 Parse errors echo wrong-typed content, unbounded. Low. Reproduced
cbom_in.rs:68 and 513; diff.rs:125.
- `"relatedCryptoMaterialProperties":"SECRET"` prints `invalid type: string "SECRET", expected struct MaterialProperties` on stderr. Same for a string as cryptoProperties, evidence, an occurrence, a property, `size` or `line`, and inside occurrenceIdentity.
- The array form `["private-key","alg",128,"SECRET"]` is accepted and SECRET is printed as the key format in normal output.
- A 20 MB string as `components` wrote 20,000,195 bytes to stderr, so the 1024-character cap does not cover errors.
- A correctly placed `value` never leaked. T27's "no output can echo them" is too strong for malformed input.
- Fix: print only the error category, line and column; accept only objects.

### U78-adv-9 Raw terminal escapes from native reports and vector files. Low. Reproduced
- diff.rs:633-690 (text) and `esc` (Markdown) do not strip control characters. A real scan of a file named `a<ESC>[2J<ESC>[1Ab.py` puts raw ESC into diff text and Markdown, and into `scan` text output. Crafted subject, generated, algorithm name and suppression reason do the same. An unknown `usage` value reaches stderr raw.
- `bench kat --vectors`: ESC in `function`, `parameterSet`, `algorithm` or the file name reaches the terminal.
- T3 covers evidence only; policy check cleans its own report output. CBOM strings are cleaned, except that U+202E (bidi override) passes.
- Fix: one output filter for all text rendering and for `aegisq: {e:#}`.

### U78-adv-10 An external provider that answers nothing exits 0. Low. Reproduced
cli cmd/bench.rs `t.pass == 0` counts all providers together. A helper answering `unsupported` to everything: external 189 skipped, RustCrypto 150 passed, exit 0, stderr empty. Skips are documented and shown in the table, but the exit code cannot gate the program under test. Fix: apply the "no test ran" error per provider.

### U78-adv-11 Best-effort identity collisions. Low. Reproduced
cbom_in.rs:576 joins unescaped fields with `|` after `clean`. Each pair below exits 0 with `--fail-on-new low` and "unchanged 1":
- ref `x`, RSA-2048, path `rsa-3072|new.py` -> ref `x|rsa-2048`, RSA-3072, path `new.py`
- paths (or bom-refs) that differ only after character 1024
- paths `a<TAB>b` -> `a<LF>b`
In AegisQ CBOMs the stored fingerprint is trusted, so an RSA-1024 at NEW.py can reuse the fingerprint of MD5 at old.py (exit 0). T27 documents that trust. Fix: length-prefix or hash the raw fields.

### U78-adv-12 Slow name classification. Low. Reproduced
20,000 components named `"rsa-"*256` (24.6 MB) take 17.5 s, linear in count, on a shared machine. Fix: cap the name length used for classification.

### U78-adv-13 Provider limits a reader could over-read. Info. Reproduced
- `--provider-timeout` is per answer; there is no run deadline. A helper sleeping 1.5 s per answer with a 2 s timeout stretched 9 cases to 27 s.
- A forked `sleep 77` outlived the run (documented residual in T29). The helper's own memory is not limited (900 MB allocated).
- Duplicate keys inside `outputs` are accepted, last one wins. No wrong pass followed.

## Questions answered
- (a) No wrong answer became a pass. Lazy: 10. Vector files: 1, 2. Hang, flood and never-read all ended as failures: external.rs, `exchange`, `read_line`, `Drop`. Surviving children and run time: 13.
- (b) Yes: 3 (real scans), 11 (crafted CBOMs).
- (c) Not from a correctly placed `value` in any spelling, nesting or duplication tried; yes when the enclosing object has the wrong type: 8.
- (d) Yes: 4, 5, 6.
- (e) Memory abort: 7. Escapes: 9. No stack overflow or quadratic growth seen.

## Considered and rejected
- Provider replies: wrong id, prefilled answers for later ids, `{}` flood, unterminated stdout flood, over-1 MiB line, 200,000-deep JSON, exit 0 mid-run, `error` to everything: every case fails, exit 1. (The prefill helper answered `unsupported` in step for the ids it guessed, so it ended as skips, exit 0, as in 10.)
- "Always reject" provider: passes the negative cases, fails the positive ones, exit 1.
- stderr flood with escapes: timeout, failures, exit 1. That run took 52 s against 12-24 s for the others; cause not isolated.
- Vector files: truncated after testGroups, duplicate testGroups, deep nesting, manifest digest mismatch, unknown algorithm: exit 2. Shortened expected value: fails.
- `value`/`Value`/`VALUE`/`key`/`id`/`securedBy`, object, array or number values, duplicate `value`, bad escape after it: no leak. Duplicate named fields are refused.
- `aegisq:quantumStatus` override and edited identities or priorities: documented trust (T12, T27).
- RSA without occurrences in a foreign CBOM: noted on stderr or as a warning, and documented.
- 100,000-deep components: refused at the recursion limit. 50,000 components: 3.3 s, 176 MB.
- New active finding beside an already suppressed one: gate exits 1.

## Not checked
AI-asset diff; signing options; SARIF/Markdown injection beyond control characters; non-Linux behaviour; aws-lc-rs as the built-in provider; full NIST sets; fuzz targets; memory with no ulimit; FNV-1a fingerprint collisions; whether the binary matches the pin.
