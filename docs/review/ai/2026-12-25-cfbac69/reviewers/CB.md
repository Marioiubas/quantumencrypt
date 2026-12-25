# G-CRYPTO review, reviewer B (CB), phase 1

This is an AI review. Role: G-CRYPTO reviewer B, independent of reviewer A. Units C1 and C2. Commit `cfbac69`, compared with `98982a7`.
Binaries: `new-all` (8112d57d...), `old-all` (9bea46d3..., the corrected one). No other report was opened.

## 1. Verdicts

| File | sha256 | Read | Verdict |
|---|---|---|---|
| `crates/aegisq-core/tests/snapshots/classification.txt` | `710307adf2eda1c29ed71fff52115964c29562c6e3ff486ce6612fcadbfaa500` | whole diff; every row and KMS line that is quantum-resistant or hybrid-pq; OID section; not every curve row | approved |
| `crates/aegisq-core/tests/snapshots/spellings.txt` | `a51761fb209a5c135e579237034c83b49e8674b22a27faab96a50b58cd1e517e` | whole diff; every line with a quantum-resistant or hybrid-pq part; the rest only by machine comparison | approved |
| `crates/aegisq-core/src/one_reading.rs` | `d216139af67d14745debb0e88c01f8e8a43805c906d71692288e43c29731d52f` | whole | approved (low CB-2 touches it) |
| `crates/aegisq-report/src/attest.rs` | `853e17e76bd166abe613b4964a77180b2f04a1fb6c9076c7d69864a88eb8a454` | all code; of its unit tests only the start | changes requested (CB-1) |
| `crates/aegisq-cli/src/cmd/attest.rs` | `4621f7bd4df698f3384a8078f12c044e66b5c541b2491b91c80110b5c225ae22` | whole | changes requested (CB-2: a stated rule is false) |
| `crates/aegisq-core/src/algorithm.rs` (ungated) | `c7c012aa71f5694eb89aca6f705454133433f4b843834e4635235f77ce55ea9f` | diff | no verdict asked; no finding |
| `crates/aegisq-core/src/algorithm/names.rs` (ungated) | `98f805630524ebe1692f21277e977c42fc47fa9df666597ffad64936ea2c5daf` | diff, and from line 1180 to the end | no verdict asked; CB-3, CB-4 |

## 2. Findings

### CB-1, medium: a `runs` member turns off the check for fields in another case
`crates/aegisq-report/src/attest.rs:320-338`. The function is new; the gap is older (old has no such check). It makes the fix incomplete.

- Input: the fixture `second.json`, signed with a test key, with `"runs":1,"Coverage":{"complete":false},` put after its first `{`. Command:
  `diff a.json b.json --require-signed --allowed-signers as --signer al@x --fail-on-new low`.

| Added to the later report | old | new |
|---|---|---|
| `"coverage":{"complete":false}` | exit 1, incomplete | exit 1, incomplete |
| `"Coverage":{"complete":false}` | exit 0 | exit 2, refused (right) |
| `"runs":1,"Coverage":{"complete":false}` | exit 0 | **exit 0, gate passes** |
| `"BomFormat":"CycloneDX","Components":[]` | exit 0 | **exit 0** |

- Cause: any non-null top-level `runs` makes the document SARIF, and then the list of fields is empty. `diff` does not look at `runs`: it reads the file as a native report. So the check and the reader disagree about the kind. In the same way `BomFormat` is not in the list used for a native report, although `bomFormat` is the field that decides the kind.
- `verify` accepts the same documents (exit 0).
- Limit: the signer must sign such a document, so this is no forgery. But the doc comment ("no field that AegisQ reads has another case") and `signing.md` are false.
- Fix: decide the kind exactly as `Snapshot::from_bytes` does. In `diff`, never use the SARIF branch. In `verify`, use it only without `tool`, `findings` and `schema_version` in any case. Always add `bomFormat` to the fields.

### CB-2, low: `verify` accepts JSON with a repeated key when `serde_json` cannot read the document
`crates/aegisq-cli/src/cmd/attest.rs:209`, with `crates/aegisq-core/src/one_reading.rs:63,70`. The check is new; old accepted all of these too.

- Input: `before.json` with a second `"findings":[]` in front, correctly signed.

| Variant | old | new |
|---|---|---|
| repeated `findings` alone | verified, 0 | refused, 1 (right) |
| also `"x":1e999` | verified, 0 | **verified, 0** |
| also `"x":"\ud800"` | verified, 0 | **verified, 0** |
| with a byte-order mark in front | verified, 0 | **verified, 0** |

- `1e999` and `"\ud800"` are correct JSON by the grammar of RFC 8259. Python reads the file and takes the last `findings`. UTF-16 is accepted as well.
- Cause: every error that is not one of three known ones becomes `NotJson`, and `verify` takes `NotJson` for "a table, or Markdown" and passes. The comment there and step 8 of `signing.md` ("If the report is JSON, refuses it ...") are false for these.
- `diff --require-signed` refuses them (exit 2), with the wrong text "it is not JSON".
- Fix: pass `NotJson` only when the text, after an optional byte-order mark and white space, does not start with `{` or `[`; otherwise refuse, or say on the result line that the reading was not checked. Verdict: the severity is low, but a stated rule is false.

### CB-3, low: a digest that is not rated is dropped beside a post-quantum signature
`crates/aegisq-core/src/algorithm/names.rs:1631,1737` (ungated). Older; the fix for short digests left it out.

- `HashML-DSA-65-with-SM3`, `SM3withMLDSA65`, `HashML-DSA-87-with-BLAKE2s`, `HashML-DSA-87-with-GOSTR3411`, `HashSLH-DSA-SHA2-256s-with-SM3`: old and new say only the scheme, `quantum-resistant`, at its full level. `HashML-DSA-87-with-SHA256` is `unknown` in new.
- SM3 and BLAKE2s give 128 bits against collisions, as SHA-256 does. `ML-KEM-768-Salsa20` lists its unrated part, these names do not.
- Cause: line 1737 skips unrated digests, line 1631 lists only broken ones; BLAKE2 without a size has no `classical_bits`, and that counts as long enough.
- Fix: with a pre-hash name, an unrated digest or one of unknown strength makes the variant `unknown`.

### CB-4, low: names read as a TLS suite skip the new check for unread parts
`crates/aegisq-core/src/algorithm/names.rs:1287` (ungated). Older; same result in old for the two that were run there (marked *).

- `TLS_CHACHA20_8_POLY1305_SHA256` * -> ChaCha20-Poly1305, quantum-resistant, level 5, but `ChaCha20-8` -> unknown.
- `TLS_AES_256_56_GCM_SHA384`, `TLS_AES_256_GCM_SHA384_DRAFT`, `PSK-AES256-none-SHA384`, `PSK-EXP-AES256-CBC-SHA384` * -> AES-256, quantum-resistant, and nothing else.
- Outside suites: `AES-256-CBC-MAC` -> AES-256-CBC, `AES-256-192-GCM` -> AES-256-GCM, `AES-256-XTS-ESSIV` -> **AES-256-SIV** (another algorithm).
- None is a registered name, so the effect is small. Fix: run `says_more` on what `suite` returns when nothing in it is worse than safe.

### CB-5, low: that only the first line of a JSON Lines file is checked is not said to users
`docs/design/signing.md` step 8, `cmd/attest.rs:206`. `{"a":1}` followed by the line `{"b":1,"b":2}` verifies with exit 0; a repeat in line 1 is refused. AegisQ writes such a file itself (the inventory feed). Neither `signing.md`, the help text nor the output says it; I found it only in the package.

### Info
- CB-6: `classification.txt` has `AES-192-XTS` as quantum-resistant, level 3. SP 800-38E and IEEE 1619 define XTS for AES-128 and AES-256 only. `unknown` would be more exact.
- CB-7: `HMAC-SHA256-32` and `-64` (tag lengths) are quantum-resistant, `UMAC-64` is reduced-margin. The same question gets two answers.
- CB-8: `kms_names` gives `PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256` as SLH-DSA-SHA2-128s, `classify` gives HashSLH-DSA-SHA2-128s. The two have different OIDs (.20 and .35). The status is right in both.
- CB-9: `{"tool":"aegisq","bomFormat":"CycloneDX",...}` is `aegisq-json` for `attest` and a CBOM for `diff`. One order of tests should serve all three places (see CB-1).

## 3. Answers to the package

**C-1**
1. DSA at every size `classically-broken`: safe direction, and FIPS 186-5 no longer approves DSA for new signatures. As a statement about cryptanalysis it is wrong for DSA-2048 and DSA-3072: 112 and 128 classical bits stand in the same row. They are quantum-vulnerable and no longer approved. Not a blocker; the owner should say in the docs that the status means "broken or withdrawn".
2. Yes, some: CB-3 and CB-4. All are invented or rare names. None of the listed snapshot lines is wrongly safe.
3. Yes. FIPS 204 section 5.4 and FIPS 205 section 10.2 ask for a digest with the strength of the parameter set. The rule should also cover CB-3.
4. FN-DSA and the older sntrup hybrid: I would prefer FN-DSA `unknown` or `reduced-margin` until the standard is out, since Falcon is `reduced-margin`. Open for the owner, not counted as a finding.
5. HMAC-RIPEMD-160 `reduced-margin` is defensible: HMAC does not need collision resistance, and the output is 160 bits, like HMAC-SHA-1.

**C-2 to C-4**
1. Statement: yes, in all forms tried. Report: no, see CB-1 (case) and CB-2 (`verify` only).
2. No, see CB-5.
3. The text is enough for an experimental feature: it is on stderr and in the diff itself. It does not change the exit status, so a job that reads only the status will not see it. A later stable version should require the flag or an explicit opt-out.
4. Yes. A key with namespace `git` on one line and the principal on another does not verify. Every line I know that OpenSSH reads otherwise is an error.
5. Yes for all failures tried: 1 or 2, never 0. The passes in CB-1 and CB-2 are checks that did not see a problem, not failures reported as 0.

## 4. Checked and held

- All 1932 lines of `spellings.txt` against `new-all`: 0 differences in algorithm or status (58 `(none)` lines print "unrecognised"). Old and new differ only in the 2 DSA lines and in review-3.
- OIDs, levels and classical bits of ML-KEM, ML-DSA, SLH-DSA, their pre-hash forms, SHA-2, SHA-3 and SHAKE: right, from my knowledge of the standards.
- About 380 names of my own: truncated SHA-2, SHAKE and BLAKE2, drafts, `none`, `NULL`, broken halves of hybrids (DH-1024, RSA-1024, P-192, secp160r1 are listed as broken beside the hybrid).
- Time of `classify` on 10 patterns from 15 to 120 KB: at most linear, 0.13 s at 120 KB.
- `verify`, with signatures I made (Ed25519, P-256, SHA-256 and SHA-512): refused were another signer, unknown key, altered byte, wrong namespace, a false namespace in the signed data, versions 0 and 2, reserved data, text before or after, two signatures, empty and 70 KB files, and a pipe or directory at the default path.
- About 45 allowed-signers forms, among them joined quotes, patterns, `namespaces` twice, options that are not supported, CR, no-break space, byte-order mark, type mismatch, compressed point, 4 Ed25519 keys of small order.
- About 20 statement forms: envelope, second subject, second digest, extra predicate field, other case, escaped repeat, control characters in the name (shown harmless).
- `diff --require-signed`: swapped, same report twice, wrong or malformed `--before-sha256`, `--after-sha256`, `--after-not-before`, `--subject`; the signer flags are required.
- The new name `DSA-2048` does not slip past a policy: a deny rule on `DSA` still matches it (exit 1).
- Changing the case of each field of a real native report (with `--ai`), one at a time: all fields that `diff` reads by type are refused, except keys inside `assumptions.thresholds`, which it only compares. In a CBOM, `bomFormat` alone passes `verify` (CB-1).
- 250 000 to 1 000 000 keys in one object: 0.5 s to 1.6 s, linear. `/dev/full` as output: exit 2.

**Not checked:** OpenSSH's own behaviour (no `ssh-keygen` here; compared by knowledge); the code inside `ssh-key`, `ed25519-dalek` and `p256`; most of `algorithm.rs` and the first 1180 lines of `names.rs` outside the diff; the unit tests of `attest.rs`; other systems than Linux; every row that is not a safe status.

## 5. Ungated files that should be gated

- `crates/aegisq-core/src/algorithm/names.rs` and `algorithm.rs`: the snapshots bind only listed names, and CB-3 and CB-4 lie outside them.
- `crates/aegisq-report/src/cbom_in.rs` (`FIELDS`) and `schema.rs` (`report_fields`): they decide what the signed-report check looks for.
