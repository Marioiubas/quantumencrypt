# CA: cryptography (classification snapshots, statements and signed reports)

> AI review, one reviewer of several. No human reviewed anything recorded here. Reviewer and author are AI models, possibly of the same family, and can share blind spots. A clean result is not proof of security. Where reviewers differ, the summary of the lead decides.

This is an AI review. Candidate 328392d, compared with cfbac69 ("old"). Programs: `bin/aegisq-new`, `bin/aegisq-old`.
Names were run through a small test (`identify_all` per line) in copies of both trees, and with `classify`.
Signatures were made by a script (SSHSIG by hand, Ed25519 and P-256): `ssh-keygen` is not installed.

## Read

| File | SHA-256 | Read |
|---|---|---|
| `aegisq-core/tests/snapshots/classification.txt` | `a51a108bf968b5895adda05c6907284d072759e9605bbda062a463cf2f16b151` | whole |
| `aegisq-core/tests/snapshots/spellings.txt` | `0b5a41c9d0afbaf1b2490427b8cd63b3aa7fc6cda804f03cd20a57f0b425aebf` | all changes; of the rest most lines whose whole result is quantum-resistant or hybrid-pq (the listing was cut near the end); other lines not |
| `aegisq-core/src/algorithm.rs` | `2c18a8d92a099cb051f60552921334eaac87d82d76566c748db5cb87a51340ce` | all code and the changes; not all unit tests |
| `aegisq-core/src/algorithm/names.rs` | `cc631755a9a41d96d5c1892f3db8acff8c3913df3151e2d71f7f9ee902450d7f` | whole |
| `aegisq-core/src/kms_names.rs` | `e1de095bc35357a84bd51a99b3348a74abf569d342b84c584f74d52ce5b7e387` | all mappings; not its tests |
| `aegisq-core/src/finding.rs` | `2c480ccc2d036a3a94f63da2ee44717c7eb50969d8c947ce174cc908752af9ca` | whole (unchanged) |
| `aegisq-core/src/recognised.rs` | `09a9bac2c8bd41c9f8ed4d7b8194bc4b2d5506f65a220d68470b550ead65a1fa` | all code; not its tests |
| `aegisq-core/src/one_reading.rs` | `d216139af67d14745debb0e88c01f8e8a43805c906d71692288e43c29731d52f` | whole, as context (unchanged) |
| `aegisq-policy/src/document.rs` | `4994776634d7a424366900b54a8555fa70bbd0729ef72903d6c2f74e46a9edfe` | whole |
| `aegisq-report/src/attest.rs` | `a10258f0ce8e977c44b645438e4c6d7605e8228624a77eea2ab375c26c47e97d` | all code, most tests |
| `aegisq-cli/src/cmd/attest.rs` | `8fdec676b5636364886494a29b07b3e1820b5403443bc5dd7ec56d3d607fb764` | whole |

Of the callers of `Document::of` I read only the parts that call it (`diff.rs`, `cbom_in.rs`, `policy.rs`, `evidence.rs`).

## Phase 1 findings

### CA-1 (low, new; list A): `verify` builds the JSON schemas again for every line of a JSON Lines file
- Where: `crates/aegisq-report/src/attest.rs:369-389` (`check_signed_file`) calls `check_signed_report` per line; that calls `schema::report_fields()`, which renders and parses two schemas each time.
- Input: a correctly signed file of n lines `{}`. `verify FILE --allowed-signers F --signer P`, user time:

| Lines | Bytes | old | new |
|---|---|---|---|
| 250 | 750 | 0.00 s | 0.13 s |
| 500 | 1500 | 0.00 s | 0.26 s |
| 1000 | 3000 | 0.00 s | 0.53 s |
| 2000 | 6000 | 0.00 s | 1.06 s |

- AegisQ writes such a file itself: the `--inventory-feed` of 8000 findings (2.5 MB) takes 4.39 s, old 0.01 s. By the same rate (calculated, not run) 100,000 records take about a minute, and `{}` lines up to the size limit of 256 MB many hours.
- Refuted? It is linear, not quadratic. The signature is checked first, so only a trusted signer can cause it, and nothing passes that should not. Hence low, although the time per byte is that of a medium one.
- Fix: compute the set of names once (a `LazyLock`, or before the loop).

### CA-2 (low, new; list A): a too short digest in front of a HashSLH-DSA name is no longer seen
- Where: `crates/aegisq-core/src/algorithm/names.rs:1670-1676` (`digests_beside`, new function), condition `i < 3 ||`.
- `classify "SHAKE-128-HashSLH-DSA-SHAKE-256s"`: old `unknown`, new **quantum-resistant, level 5**. The same for `SHAKE128-HashSLH-DSA-SHAKE-256s` and `SHA2-256-with-HashSLH-DSA-SHA2-256s`.
- Expected `unknown`, as for the same digest behind the name, and as for `SHA256-HashSLH-DSA-SHA2-256s`, which is right. FIPS 205 section 10.2 asks for a digest as strong as the set; these give 128 bits of 256. The comment at `names.rs:1790` states that rule.
- Cause: `i < 3` is there so that the index does not underflow, but it answers "yes, this is a parameter set" for any number among the first three words. So the digest in front is taken for the family of the set.
- It reaches a scan: the name in `ssl_ciphers` of an `nginx.conf` is reported quantum-resistant.
- Refuted? The spelling is rare, and the digest is still an approved one. Hence low.
- Fix, tried in my copy: `[2, 3].iter().any(|b| i.checked_sub(*b).is_some_and(|j| matches!(words[j], Known("slhdsa" | "hashslhdsa" | "sphincs"))))`. The three names become `unknown`; all tests of `aegisq-core` pass, the snapshots included.

### CA-3 (low, older; list B): some parts that have no safe status are still dropped beside a safe name
Same result in old and new; each is reported as safe, with nothing said about the part:
- in a suite: `TLS_PSK_WITH_AES_256_CBC_SM3`, `TLS_AES_256_GCM_SM3`, `..._CBC_SHA224`, `..._CTR_UMAC64`, `TLS_CHACHA20_POLY1305_SIPHASH`. Outside a suite `AES-256-CBC-SM3` lists SM3;
- `AES-256-SEED` (`SEED` alone is reduced-margin; dropped on purpose at `names.rs:1164`), `HKDF-SHA256-SM3`, `HMAC-SHA256-UMAC-32`, `scrypt-SipHash`;
- `ML-KEM-768-AES-192-XTS`, `ML-KEM-768-AES-56`: AES with status `unknown` is dropped, Salsa20 and ChaCha8 in the same place are listed;
- `TLS_MLKEM768_RSA_WITH_AES_256_GCM_SHA384` becomes `Hybrid-RSA-MLKEM768`, hybrid-pq. RSA is the authentication there. `TLS_X25519MLKEM768_RSA_WITH_...` lists RSA as quantum-vulnerable, which is right.
- Refuted? None is a registered name. Fix: list every part whose status is not safe, also in `suite`.

### CA-4 (low, older; list B): `verify` accepts a repeated key when the JSON text starts with a scalar, or with an array whose first item is one
- Where: `attest.rs:395-404` (`starts_as_json`).
- Signed files, all `verified`, exit 0, in old and new: `[1, 1e999, {"b":1,"b":2}]`, `[-1,"\ud800",{"b":1,"b":2}]`, and the two lines `1` and `{"b":1,"b":2}`.
- The first two are correct JSON by RFC 8259, so step 8 of `docs/design/signing.md` ("If the report is JSON, refuses it when an object repeats a key") is not true for them. `[1,{"a":1,"a":2}]` is refused, which is right.
- Refuted? AegisQ writes no such file, and `diff --require-signed` refuses all of them (exit 2).
- Fix: also count a digit, `-`, `t`, `f`, `n` after `[`, or say so in step 8.

### Info
- CA-5: parameter sets that do not exist get a safe status without a level: `SLH-DSA-SHA3-256s`, `BLAKE2b-1024`, `BLAKE2s-512`. `SLH-DSA-SHA2-512s` and `ML-KEM-2048` are `unknown`. `ML-KEM-768-ML-KEM-512` gives only ML-KEM-768. Older. List B.
- CA-6: `docs/design/signing.md` step 8 does not say that JSON Lines are checked line by line, nor that text which starts as JSON and cannot be read is refused. The code does more than the text says. List B.
- CA-7: a signed native report may give a location as an array (`"location":["a.py",3]`), and `diff` reads it as an object. The finding still counts (exit 1). List B.
- CA-8: two time tests of `aegisq-core` (`a_long_list_of_names_is_read_in_linear_time`, `a_line_of_mixed_pieces_is_read_in_linear_time`) failed once at a machine load of about 14 and passed in the next run of the same code. List B.

## Verdict

| File | Verdict | Reason |
|---|---|---|
| `classification.txt` | approved | every row judged; no wrong status, level, strength or OID found that reads safer than the truth |
| `spellings.txt` | approved | the changed rows are right; see "Read" for what was not judged |
| `algorithm.rs`, `kms_names.rs`, `finding.rs`, `recognised.rs` | approved | no finding of their own |
| `algorithm/names.rs` | approved, CA-2 to be fixed | CA-2 is new but needs a rare spelling |
| `document.rs` | approved | one rule for the kind; reader and check agree in every case tried |
| `report/src/attest.rs` | approved, CA-1 to be fixed | no wrong signature or statement accepted; CA-1 and CA-4 are low |
| `cli/src/cmd/attest.rs` | approved | exit codes and labels right in every case tried |

## Phase 2

Every old finding was run in new with the input of the report and a variation.

| Old | Result | What I ran |
|---|---|---|
| CA-1 = CB-1 | fixed | `runs` as `[]`, `"x"`, `1`, each with `Coverage`: `diff` exit 0 in old, 2 in new. Variations: `$schema`+`version`+`runs`, `bomFormat: null`+`runs`+`COVERAGE`, `BomFormat`+`Components`: 2. `verify` refuses them all, and `{"tool":"aegisq","runs":[],"Findings":[1]}` |
| CA-2 = CB-2 | fixed for objects | byte-order mark, `1e999`, `NaN`, lone surrogate, Latin-1, UTF-16, and as variations UTF-32 and data after the end: exit 0 in old, 1 in new. A rest with a scalar first: CA-4 above |
| CA-3 = CB-3 | fixed as reported | all 16 names are `unknown` or list the part. Variations: `Whirlpool-HashML-DSA-44`, `...-with-SHA512-SHA256`, BLAKE2b, Keccak. Rests: CA-2 (new) and CA-3 above |
| CA-4 | fixed | `DSA-4096` and `DSA-15360`: 128 bits |
| CB-4 | fixed for parts not understood | the 5 suites and `AES-256-CBC-MAC`, `AES-256-192-GCM`, `AES-256-XTS-ESSIV` are `unknown`. Variations: `TLS_CHACHA20_12_...`, `EXPORT1024`, `CCM_4`, `anon`, `SHA999`: unknown. `PSK-...-TEST` lists an unknown part. Known parts without a rating: CA-3 above |
| CB-5 | fixed in code, not in the text | a repeat in line 2: exit 0 in old, 1 in new; also with CRLF, empty lines and other case. Text: CA-6. Cost: CA-1 |
| CB-6 | fixed | `AES-192-XTS` and `aes-192-xts-plain`: `unknown` |
| CB-7 (info) | not changed | `HMAC-SHA256-32` is quantum-resistant, `UMAC-32` and `UMAC-64` are reduced-margin |
| CB-8 | fixed | Terraform file with `PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256`: HashSLH-DSA-SHA2-128s, OID .35 (old: .20) |
| CB-9 | fixed | `{"tool":"aegisq","bomFormat":"CycloneDX"}`: `attest` now says `cyclonedx`; with `null`, `aegisq-json` |

The question of DSA being called `classically-broken` at every size is for the owner and still open. I agree that the direction is safe.

## Checked and found sound

- **Names:** about 29,000 generated names, old against new. Three became safer (CA-2), more than 1000 stopped being safe, and none lost a broken or quantum-vulnerable part. Every hybrid with a broken half tried (P-192, secp112r1, RSA-512, RSA-1024, DH-768, DH-1024, SIKE, Rainbow) lists that half. ML-KEM-2048, -256 and -7680, ML-DSA-128, FN-DSA-256 and drafts are `unknown`; Kyber is reduced-margin.
- **Digests:** SHA-256 with ML-DSA-65 or -87, SHA-384 with -87, SHAKE128 with -65, SHA-1 and MD5 are not accepted behind the name.
- **OIDs** in `recognised.rs` (AES, HMAC, PBES1, PKCS#12, OIW, key wraps, HKDF) and all KMS mappings: right, from my own knowledge.
- **Signatures**, refused with exit 1: changed bytes, another namespace (also only outside the signed part), versions 0 and 2, reserved data, another hash name, SHA-1, another key, a key put in place of another, S+L, zero P-256 values, text before or after, two signatures, a principal in another case. A pattern or list as `--signer`: 2.
- **Allowed signers**, exit 2: validity options, `cert-authority` in any case, patterns, negation, byte-order mark, no-break space, vertical tab, and 10 encodings of small-order or invalid Ed25519 points. A key with namespace `git` on one line and the principal on another does not verify.
- **Statements:** 17 changed forms refused (digest changed, upper case, repeats at any depth, escaped or in other case, a second digest, byte-order mark, trailing data, envelope, changed `review`). A signature over the report does not pass for one over the statement.
- **`diff --require-signed`**, exit 2: unsigned, signature of the other file, swapped, equal time, a time that is earlier only by its zone, other subject, wrong digest, too old, directory or pipe as signature. New finding: 1. A repeated property of each of 29 names in a CBOM never hid the new finding.
- **Output:** UNREVIEWED is printed in every `verify`, `attest` and signed `diff` run; a full disk gives exit 2. Text, JSON, CBOM, SARIF, Markdown and the feed all verify.
- **Time** of `identify_all`: names of up to 28 KB in 0.01 s, linear.

## Not checked

OpenSSH itself; the inside of `ssh-key`, `ed25519-dalek`, `p256` and `serde_json`; the standards' texts (facts are from memory); Windows; the lines of `spellings.txt` named above; most of `cbom_in.rs` and `diff.rs`.

## Doubts/dissent

- CA-1 could be called medium by the time per byte. I chose low because a trusted signer is needed and it fails closed.
- FN-DSA is quantum-resistant while FIPS 206 is, to my knowledge, not final. `Falcon` is reduced-margin. The owner's decision.
