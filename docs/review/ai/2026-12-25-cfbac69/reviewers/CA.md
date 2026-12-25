# G-CRYPTO reviewer A (CA), units C1 and C2, phase 1 and phase 2

This is an AI review. Commit under review: cfbac69. Compared with: 98982a7.
All "old" results come from a binary that I built myself from an unmodified copy of `old/` with every feature on (sha256 `9bea46d3...`). The first `bin/old-all` was not used: it was a copy of `new-default`.
`ssh-keygen` is not installed. Signatures were made with throwaway keys by a small script. OpenSSH's rules were compared from knowledge of its `sshsig.c`, not by running it.

## Files and verdicts

| File | SHA-256 | Read | Verdict |
|---|---|---|---|
| `crates/aegisq-core/tests/snapshots/classification.txt` | `710307adf2eda1c29ed71fff52115964c29562c6e3ff486ce6612fcadbfaa500` | whole diff, every changed row | **approved** (note: CA-4) |
| `crates/aegisq-core/tests/snapshots/spellings.txt` | `a51761fb209a5c135e579237034c83b49e8674b22a27faab96a50b58cd1e517e` | whole diff, every changed row | **approved** |
| `crates/aegisq-core/src/one_reading.rs` | `d216139af67d14745debb0e88c01f8e8a43805c906d71692288e43c29731d52f` | whole | **approved** |
| `crates/aegisq-report/src/attest.rs` | `853e17e76bd166abe613b4964a77180b2f04a1fb6c9076c7d69864a88eb8a454` | whole | **changes requested**: a stated rule is false (CA-1) |
| `crates/aegisq-cli/src/cmd/attest.rs` | `4621f7bd4df698f3384a8078f12c044e66b5c541b2491b91c80110b5c225ae22` | whole | **approved** (CA-2 is low) |
| `crates/aegisq-core/src/algorithm.rs` (ungated) | `c7c012aa71f5694eb89aca6f705454133433f4b843834e4635235f77ce55ea9f` | diff and the parts it touches | **approved** (CA-4 is low) |
| `crates/aegisq-core/src/algorithm/names.rs` (ungated) | `98f805630524ebe1692f21277e977c42fc47fa9df666597ffad64936ea2c5daf` | diff, vocabulary, `digests`, `ciphers`, `post_quantum`, `identify_all` | **changes requested**: the rule in its header is false (CA-3) |

## Findings

### CA-1 (low, as V5-2 was, new code; the fix of V5-2 has a hole): a top-level `runs` switches off the check of fields in another case
- Where: `crates/aegisq-report/src/attest.rs:320-337` (`check_signed_report`, arm `runs: Some(_)`, which passes an empty list of fields).
- Input: a signed native report with `"runs": []` (or `"runs": "x"`) and `"Coverage": {"complete": false, ...}` in place of `coverage`.
- `diff b.json v.json --require-signed --allowed-signers F --signer a@x --fail-on-new low`:
  - `coverage` in its right case: exit 1 ("incomplete scan, the evidence is inconclusive").
  - `Coverage`, no `runs`: old exit 0, new exit 2 ("differ only in case"). This is the fix.
  - `Coverage` and `"runs": []`: old exit 0, **new exit 0**. The gate passes; stderr only says that the report "does not say whether its scan was complete".
  - Go's `encoding/json` reads the same bytes as an incomplete scan (run: `Complete == false`).
- `verify` accepts it too: `{"tool":"aegisq","runs":[],"Findings":[1]}` gives `verified`, exit 0. Without `runs` it is refused, exit 1.
- Cause: the kind of a document is guessed from `runs`, but the reader (`diff.rs`, `Snapshot::from_bytes`) knows only `bomFormat` and reads everything else as a native report.
- Limits: a trusted signer must have signed such a document. The feature is not on by default. Without the trick, a missing `coverage` also passes, with the same note.
- False texts: `docs/design/signing.md` ("Signed diffs", step 8 of "Verification", and the threats table) and the comments at `attest.rs:316-319` and `cmd/attest.rs:262-265`.
- Fix: in `diff`, use the same test as the reader (`bomFormat` or not). In `verify`, take a file for SARIF only if it has `runs` and no `tool` that is `aegisq`.

### CA-2 (low, new code): `verify` treats a report that is almost JSON as "not JSON" and says nothing about repeated keys
- Where: `crates/aegisq-cli/src/cmd/attest.rs:209` (`Err(NoReading::NotJson) => {}`), with `one_reading.rs:63-74`.
- Input: signed files that hold `"findings":[],"findings":[1]` and also one of: a byte-order mark at the start, `1e999`, `NaN`, `"\ud800"`, a Latin-1 byte, UTF-16, or a repeat on the second line of a JSON Lines file.
- Observed: all `verified`, exit 0, old and new. Python's `json` reads the `1e999` and `"\ud800"` files and takes the last value. The same repeat in plain JSON is refused by new (exit 1).
- `diff --require-signed` is not affected: it refuses all that is not JSON.
- Fix: when the text starts with `{` or `[` after white space or a byte-order mark and does not parse, refuse it or print a note that its content was not checked. Say in the help that only the first line of JSON Lines is checked.

### CA-3 (low, older than 98982a7, left open by the fix for short digests): an unrated or unsized digest beside a post-quantum name is dropped, and the name stays safe
- Where: `crates/aegisq-core/src/algorithm/names.rs:1737-1738`, `post_quantum`: `find(|h| !is_unrated(h))`, `classical_bits.is_some_and(..)`; `weak_beside` lists unrated ciphers but no hashes (ungated file).
- `classify`, old and new the same, each one line, quantum-resistant, level 5: `HashML-DSA-87-with-SM3`, `-with-BLAKE2s`, `-with-BLAKE2s-256` (128 bits against collisions, 256 needed), `-with-Whirlpool`, `HashSLH-DSA-SHA2-256s-with-SM3`; also `HashML-DSA-65-with-Tiger` and `ML-KEM-768-SM3`. The digest is not listed.
- Beside a cipher, a MAC or a number is dropped in the same way: `AES-256-CTR-siphash`, `AES-256-CTR-KMAC`, `AES-256-wrap-40` and `AES-256-128-GCM` are all quantum-resistant, level 5, with nothing said about the rest.
- Order matters: `HashML-DSA-87-with-SHA512-SHA256` is unknown, `HashML-DSA-87-with-SHA256-SHA512` is quantum-resistant (only the last digest counts).
- By contrast `AES-256-GCM-SM3` now lists SM3 as unknown.
- FIPS 204 section 5.4 asks for an approved hash of enough strength; none of SM3, BLAKE2s, Whirlpool and Tiger is one.
- Fix: with `prehash`, every digest must be rated, approved and strong enough, else "unrecognised variant"; list unrated hashes as `identify_one` does for ciphers.

### CA-4 (low, new): classical strength of large DSA keys is higher than the truth
- Where: `algorithm.rs:257-267` (ungated); rows `DSA-4096` (152), `DSA-6144` (176), `DSA-7680` (192), `DSA-8192` (200), `DSA-15360` (256) of `classification.txt`.
- The strength of DSA is the smaller of what `p` and `q` give. FIPS 186-4 has no `q` above 256 bits, so 128 bits is the most for a key made by that standard. SP 800-57 Table 2 gives 192 and 256 only with `q` of 384 and 512 bits.
- The status is `classically-broken` whatever the size, so no gate is weakened. The number reaches reports and the CBOM.
- Fix: at most 128, or no number when `q` is not known.

## Answers: C-1 (snapshots)
1. DSA `classically-broken` at 2048 and 3072: the safe side, but not exact. No classical attack is known; FIPS 186-5 withdrew signing and Shor's algorithm breaks it, so `quantum-vulnerable` with a note "withdrawn" would be the true word. A row that says "broken" and "112 bits" contradicts itself. The owner should decide; not a safety fault.
2. Is any name read as safer than it is? Yes, CA-3. All 28 rows of `review-3` are right. I tried about 250 names of my own, and 9 names each followed by every word of the vocabulary; what stayed safe and should not is listed in CA-3.
3. Prehash too short is `unknown`: right (128, 192 and 256 bits for the three classes). See CA-3 for digests without a number.
4. FN-DSA `quantum-resistant` before FIPS 206 is published: `unknown` or `reduced-margin` is more honest, as for Falcon. The owner's decision.
5. `HMAC-RIPEMD-160` `reduced-margin`: reasonable (160 bits, not approved, no known break of HMAC).

Every changed row was judged: AEGIS and Ascon to `ae`, Salsa20 to `stream-cipher`: right. `GOST R 34.11` unknown: right. The four "unrecognised variant" rows: right. The ten DSA rows: name, size and OID right, strength see CA-4.

## Answers: C-2, C-3, C-4 (signing)
1. Statement: yes, one reading. Report under it: not fully, CA-1 and CA-2.
2. JSON Lines: `signing.md` does not say that only the first line is checked. It should (CA-2).
3. `--before-sha256`: the text is enough for an experimental command, since it is printed on stderr and in every format. A gate would be safer if it refused; the owner's decision.
4. One line must hold key, namespace and principal: held (table below). No line found that OpenSSH refuses or reads otherwise and AegisQ takes.
5. Exit codes: no failure gave 0. A closed standard output with a valid signature gives 0, as documented.

## Checked and held
- SSHSIG: wrong namespace, namespace changed only outside the signed part, version 0 and 2, reserved data, trailing bytes in the blob, text after the END line, two armours, RSA or Ed25519 as algorithm on another key, another key's signature under the listed key, an unlisted key, a weak key: all refused. Ed25519 with SHA-256 and SHA-512 and P-256 verify.
- Allowed signers: more than 50 lines (quotes, options twice, trailing commas, patterns, negation, CR, NUL, VT, NEL, U+2028, wrong key type, split key, extra bytes, `cert-authority`, validity): result and message the same as old; every restriction is honoured or refused.
- Statement: 18 variants (repeats, escapes, case, U+017F, second reading in the subject, BOM, trailing data, DSSE): refused where they should be. Terminal control characters in the subject name are not printed.
- `--before-sha256`: right, wrong, short, empty, upper case, without `--require-signed`: 0, 2, 2, 2, 0, 2. Swapped inputs are refused also with `--allow-unordered`.
- Exit codes with a full disk (`/dev/full`) on stdout or stderr: 2. A pipe at the default signature path: 2 at once. `attest -o` over the report, also through a symbolic link: 2.
- Time is linear: 2.3, 4.7 and 9.5 MB of keys take 0.35, 0.67 and 1.73 s; 1, 2 and 4 MB of objects 0.08, 0.14 and 0.26 s; 2000, 4000 and 8000 signers 0.05, 0.08 and 0.13 s.
- The built binary gives the result that `spellings.txt` states for each of its 1728 different names.

## Not checked
- OpenSSH itself was not run. The inside of `ssh-key`, `p256`, `ed25519-dalek` and `serde_json`. Windows.
- The unchanged rows of the two snapshots were not judged one by one.
- `recognised.rs` and `untrusted.rs` belong to other units.

## Ungated files that should be gated
- `crates/aegisq-core/src/algorithm.rs` and `algorithm/names.rs`: they decide every status, and CA-3 does not show in either snapshot.
- `crates/aegisq-report/src/schema.rs` (`report_fields`) and `cbom_in.rs` (`FIELDS`): the case check of signed reports rests on these lists.

## Phase 2: old findings

The phase 1 findings above were written before the old reports and RESPONSE.md were opened. Afterwards only the severity of CA-1 (now as V5-2), the cipher examples in CA-3 and the verdicts were filled in. CA-1 is a hole in the fix of V5-2, CA-2 a rest of V5-3, CA-3 a rest of V4-2 and V4-6. CA-4 is new.

| ID | Result | Evidence (old, then new) |
|---|---|---|
| V4-1 | fixed | 3500, 7000 and 14000 names on a second line of nginx.conf: 4.6, 7.7, 18.9 s; now 0.13, 0.32, 0.56 s. `openssl.cnf` after a backslash: 8.2 to 0.32 s. `ssl_ecdh_curve`: 8.5 to 0.40 s |
| V4-2 | partly | all names of the report are right now; the general rule is still false (CA-3) |
| V4-3 | fixed | the Lua quote: 0 findings, now RC4 is found. Also with a `[[ ]]` string, a brace in a string and a comment |
| V4-4 | fixed for `openssl.cnf` and OpenVPN | `default_md`, `default_bits` (also upper case and a comment), `cipher BF-CBC`, `auth MD5`, `data-ciphers`: 0 findings, now all found. `ipsec.conf`: complete, now incomplete; not read, as the answer says. Accepted |
| V4-5 | fixed in `identify_all` | it uses a set (read). `classify` with one 91 KB list still takes 7 s: it prints the whole input again for each algorithm (`cmd/classify.rs`). Info only, since the text is the user's own argument |
| V4-6 | partly | SHA-224, SHA-256 and SHA-384 with level 5 are unknown now; unrated and unsized digests are not caught (CA-3) |
| V4-7 | fixed, one rest | `HIGH:RC4-SHA:!RC4` no longer reports RC4; `@SECLEVEL=0` gives one more unknown finding. `HIGH:+RC4` still reports RC4, which is too much and not too little; the answer says so. Accepted |
| V5-1 | fixed | old baseline: exit 0 without a note; now exit 0 with the limit in text, JSON and Markdown, and exit 2 with `--before-sha256` of the right one |
| V5-2 | partly | `Coverage` in place of `coverage`: exit 0, now 2. With `"runs": []` beside it still 0 (CA-1) |
| V5-3 | partly | a repeat in plain JSON: exit 0, now 1. Text that is almost JSON still passes without a note (CA-2). The author's answer names JSON Lines, but `signing.md` does not |
| V5-4 | fixed | 200 nested arrays: `verify` now says "nested too deeply to be read", exit 1 |
| V5-5 | answer accepted | `>&-` with a valid signature: exit 0, with a bad one: exit 1. The status is right and the text is in `signing.md` |

RESPONSE.md describes its open points for these units truthfully (V5-5, V5-3, V4-4, V4-7), except that V4-2 is given as done in general ("a name with a part that is not understood is unknown"), which CA-3 disproves.
