# Review PB: `crates/aegisq-report/src/diff.rs`

> **This is an AI review. No human reviewed anything recorded here.** Reviewer and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security. This is the report of one reviewer as it was given; the lead's decisions are in the report of the unit.

Role: independent reviewer of the whole file, at pin b6f67ba (new), compared with 7691e3b (old).

| File | SHA-256 | Read |
|---|---|---|
| crates/aegisq-report/src/diff.rs | 3b30445258c8ab323fee9829b070596ddc013465820f80d6602a9a17da4092ca | in full (2129 lines) |
| crates/aegisq-report/src/cbom_in.rs | 4ccd8c470dcf5e2bf1c05e45dc9a75cce0986e6df22afc4c27fbed1ea041a9fc | code in full, tests not |
| crates/aegisq-report/src/json_in.rs | 4f5bca27764ada134a27265b9c5dd5735b1ff5a8538c21a42749848c3058d580 | in full |
| crates/aegisq-core/src/sizes.rs, one_reading.rs | 2719c1e1…, d216139a… | in full |
| crates/aegisq-core/src/algorithm.rs | b34ce727… | constructors and OIDs (to about line 900) |
| crates/aegisq-core/src/algorithm/names.rs | e83f0eaf… | parts only (about lines 860-1420 and 1880-2010) |
| crates/aegisq-cli/src/cmd/diff.rs | 79b58223… | lines 95-240 (exit code) |

Verdicts are given only for diff.rs, which is the unit. The other files were read as context.

## What a user expects, and what the code does

Expected of `--fail-on-new`: fail when something is new, active again, or weaker at the same place: a broken algorithm where none was, fewer bits, a smaller size, a lower stated level, an older protocol version, one more weak part, or a strength that was known and is not any more. Pass when equal, stronger, or only spelled differently.

Implemented: pair by place, name, algorithm and usage; then priority; then status; then, at equal status, claimed bits, size and level, the weakest part of each kind (curve, digest, each other family), a newly broken kind, and for protocols the oldest version that only one side has plus any new weak name. A changed name is "resolved" plus "new", so it fails the gate.

## What was checked

All with the built programs, new and old, both directions.

- 31,704 pairs of one algorithm name with every spelling of size, curve and mode (RSA, DSA, DH, EC, AES, SHA-2, SHA-3, HMAC, HKDF, BLAKE, ML-KEM, ML-DSA, SLH-DSA and others). With a consistent name no fall was missed in new. Old missed many.
- All signature algorithm names × all, inside a certificate.
- Key `size` as public key, private key and certificate key: 3 × 3,554 pairs. `classicalSecurityLevel` and `nistQuantumSecurityLevel`: 17 names.
- Protocols: versions, referenced algorithms and cipher suites, all × all.
- 42 certificate signatures × all: no pair compares worse with itself, and no non-transitive triple. Pairs that are "worsened" in both directions exist (PB-6).
- 24 real edits, scanned and then compared through JSON and CBOM with exit codes: weaker key, curve, digest and cipher, a second equal call, a moved line, a renamed file, two findings that swap, one worse beside one equal, suppress, unsuppress, both at once, TLS versions, lost hybrid group, SSH. As expected or documented, except Java `g.initialize(3072)` to 512 as a later statement, which is unchanged: a known limit of the scan.
- Exit code for a part scan, an incomplete scan, and a report without coverage. A real scan compared with itself in four format combinations, and an old report with a new one: no false change.
- Caps: 300 weak suites or 300 broken referenced algorithms, then one more weak suite or TLS 1.0: still "worsened".
- Time: 5,000, 10,000 and 20,000 distinct algorithms took 1.4, 3.1 and 4.7 s; protocols with 100 suites each, names and fields up to 150 kB, and 40,000 equal findings (1 s) were linear or better. Hostile sizes and Unicode: no panic.

## Findings

No finding is a regression. All are "older": the old program passes too.

### PB-1, medium, older, list A: the size of a symmetric key can fall unseen
`crates/aegisq-report/src/cbom_in.rs:776` (`with_size`), so diff.rs never gets the size.
Input: CBOM with algorithm `AES` (no parameter set) and a `related-crypto-material` of type `secret-key` with `algorithmRef` to it and `size` 256; later 128 (also 128 to 64, and 256 to none). The same for `AES-GCM`, `ChaCha20`, `HMAC` and `Camellia`.
Observed: `unchanged 1`, `--fail-on-new info` exits 0, and no note of other content. Expected: "worsened", exit 1. An unknown name (`frob`, 2048 to 1024) and `RSA` do report it. STABILITY.md says that a smaller size is "worsened". It is not a common form: many CBOMs give the size as `parameterSetIdentifier`, where the fall is seen.
Cause: `sized()` knows public-key families only, and the fallback keeps the size only for `Family::Other`.
Fix: keep the size in the parameter set for every family where it is a key length (AES, other ciphers, HMAC), and leave out only the post-quantum families.

### PB-2, low, older, list A: a lower `nistQuantumSecurityLevel` is not "worsened"
`cbom_in.rs:725` (the exact-name branch of `algorithm_of` keeps the level of the name and drops the stated one), used by `diff.rs:903`.
Input: algorithm `ML-DSA` with `nistQuantumSecurityLevel` 5, later 2; also `ML-KEM` 5 to 1, `AES-256` 5 to 3.
Observed: `unchanged`, exit 0. Expected: "worsened": STABILITY.md ("and so is a stated level that falls") and the comment at `diff.rs:955` say so. It works for `HMAC-SHA256` only by the other branch. The test `a_lower_level_is_worse_beside_every_name` sets `classicalSecurityLevel` only, so it does not see this.
Fix: in the exact branch take the lower of the two levels, as is done for the bits, and add the field to the test; or say in the document that only `classicalSecurityLevel` counts. For an algorithm of status `unknown` the level is dropped on purpose; then the document should say it.

### PB-3, low, older, list B: what a protocol of another tool's CBOM refers to is not compared
`cbom_in.rs:1458` (`covered`) and `diff.rs:983`.
Input: protocol `tls` 1.2 with `cryptoRefArray` to `RSA` set 4096, later 2048; or AES 256, later 128; or TLS 1.0 that loses `X25519MLKEM768`.
Observed: `unchanged`, exit 0. The output does say that one unchanged finding has other content. Expected: "worsened". In native scans these algorithms are findings of their own, and the gate fails.

### PB-4, low, older, list B: a broken size that is no longer given reads as "improved"
`diff.rs:983` (status decides before `weaker`).
Input: `RSA` with parameter set 1024, later `RSA` without one. Also DH, ECDSA P-192, and a key `size` of 1024 that is removed.
Observed: `improved`, exit 0. Nothing shows that the key is larger; from 2048 to nothing is "worsened". Suggestion: treat a lost size as "worsened", or say it in the documents.

### PB-5, low, older, list B: a weaker digest in a certificate signature that is not broken
`diff.rs:770-830`, as `recognised` does not give the digest of such a signature.
Input: signature `SHA512withRSA` (4096), later `SHA224withRSA` (4096). Observed: `unchanged`, exit 0. `MD5withRSA` to `MD2withRSA` is `unchanged` too. A change to MD5 or SHA-1 is seen.

### PB-6, info, older, list B: false alarms, and an unknown name
- `SLH-DSA-SHA2-128s` and `ML-DSA-44` as certificate signature are "worsened" in both directions, as different families are not compared. The same for a composite such as `ML-DSA-65-RSA3072` and a plain RSA or ECDSA signature.
- `AES-256` with `256` and then `256 bits` beside it is "worsened" (the second spelling is not understood).
- `XMSS` with `XMSS-SHA2_10_512` and then `XMSS-SHA2_10_256` is `unchanged` (the first number is taken as the size).

## Suspicious, but refuted

- P-192 to RSA-1024 is "unchanged" in new and "worsened" in old: both have 80 bits in the table used, so new is right.
- SHA256withRSA (2048) to SHA224withECDSA (P-256) and about 60 like it, "worsened" only in old: the old result came from the missing parameter set, not from strength.
- RSA or EC to ML-DSA or SLH-DSA with fewer classical bits is not worse: intended (`to_pq`).
- SSLv3 to TLS 1.0, and TLS 1.0 to 1.1, exit 0 in new and 1 in old: documented in STABILITY.md.
- The cap of 256 kept weak parts: could not be made to hide a new weak part in the cases above.
- Suppressing an old finding while a new equal one is added above it: still 1 new, exit 1.
- RSA-4096 and RSA-1024 that swap lines are 2 unchanged: right, the file has the same two keys.
- A later report without coverage passes with a warning: documented.

## Not checked

- Most of names.rs and the tests of algorithm.rs; the test suites were not run, and there was no fuzzing.
- `aegisq:weakVersions` cut at 1,024 characters: seen in the code, not reproduced as a wrong result.
- The `--ai` section of the diff, and `probe` reports, were read in the code and not run.

## Verdict

- crates/aegisq-report/src/diff.rs (3b304452…): **approve**. The faults found that need a code change (PB-1, PB-2) are in cbom_in.rs, which feeds it.
