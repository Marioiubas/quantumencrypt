# V4: classification snapshots, name reader, configuration reader (commit 98982a7)

This is an AI review. The author and the reviewers may share blind spots. S = the shared scratchpad; inputs are in S/w6/V4.

## Files and verdicts

| File | SHA-256 | Gate | Verdict |
|---|---|---|---|
| `crates/aegisq-core/tests/snapshots/classification.txt` | `5599b4d60f6a831d267598a1c77ad85be0506d6dabacc12c622888714f2c990e` | G-CRYPTO | **approved** |
| `crates/aegisq-core/tests/snapshots/spellings.txt` | `ecc67546713d2bd8be23e46a23ce9da5f229e1aee655f0c32dca03cadf94e5ef` | G-CRYPTO | **approved** |
| `crates/aegisq-core/src/algorithm.rs` | `f4df380fdcacc30c7907f9e0d08987a34e3c418d092e8dffaaaeac3ea0033da7` | none | approved |
| `crates/aegisq-core/src/algorithm/names.rs` | `baa8720f75de86567323637839ebb37ede5777b89746b47fca9a0c384e2b0114` | none | **changes requested** (V4-2: the rule in its header is false in practice) |
| `crates/aegisq-discovery/src/protocols.rs` | `a37ca91b2e3afb3b35ba2dbea4de1953c5ff147a662975798005823623dfbbfb` | none | **changes requested** (V4-1) |
| `crates/aegisq-discovery/src/protocols/lexer.rs` | `0f4b66d4166076e9c44a5d7d47a0a4a2fa37521dfbbf0ec8a041a7196113c06f` | none | approved |

Read: every changed row of both snapshots; the diff of `algorithm.rs`; all of `names.rs` and `lexer.rs`; all of `protocols.rs`. The unchanged rows of the snapshots, `kms_names.rs` and `source.rs` were not reviewed again.

## Findings

Phase 1 was written before the old report was opened.

### V4-1, medium, new since 4cfb921: a small configuration file stalls the scan
`protocols.rs`, `Excerpts::add`. The limit `MAX_MASKED` counts only excerpts that start at the statement. When a value is on a continuation line, the last arm (`(line, _) => with_evidence(line)`) masks that whole line again for every distinct algorithm, because each one has another offset, and the shared excerpt is found by offset.

Input: `ssl_ciphers 'a`, a newline, then `RSA-1024:RSA-1025:...` on one line, then `';`.

| Input | Size | aegisq-6 | aegisq-pin |
|---|---|---|---|
| 7,500 names, nginx.conf (`scale/n7500`) | 75 KB | 7.2 s | not run |
| the same after `\` in openssl.cnf (`conf5/a`) | 75 KB | 6.7 s | 0.01 s |
| 15,000 names | 150 KB | 15.1 s | not run |
| 30,000 names | 300 KB | 24.0 s | not run |
| 58,976 names, nginx.conf (`perf/p1`) | 581 KB | 44.7 s | 0.02 s |
| the same after `\` in httpd.conf (`perf/p6`) | 581 KB | 53.0 s | 0.01 s |
| the same in openssl.cnf (`perf/p7`) | 581 KB | 50.7 s | not run |
| `rsaN` names in `ssl_ecdh_curve` (`perf/p17`) | 792 KB | over 60 s, stopped | 0.01 s |
| the same names on the first line (`perf/p2`) | 581 KB | 0.6 s | not run |

Cost is about 1 ms per distinct name, so it grows with the names, not with the square. The file must be hostile. The pinned version is fast only because it did not read continuation lines. The test `long_files_are_read_in_linear_time` has many distinct names only for SSH, where all share one offset.
Fix: keep the last excerpt by the start of the line, not by the offset, when the whole line is shown; let the limit cover this arm; add this input to the test.

### V4-2, low, older: a name with an unread part still gets a safe status
`names.rs`, `has_unread_part`. The header says "Every part of a name has to be understood before the name may get a safe status", and the answer to C1b-5 says a digest speaks for the name "only when nothing else is left". For names without a post-quantum part, known words and numbers that no rule used are dropped.

| Name | Result | Unread |
|---|---|---|
| `AES-256-NULL`, `SHA512-NULL` | AES-256, SHA-512: quantum-resistant | `NULL` |
| `SHA256-1024`, `AES-256-56` | SHA-256, AES-256: quantum-resistant | the number |
| `SHA256-draft`, `AES-256-none` | quantum-resistant | the mark |
| `ChaCha20/12`, `ChaCha20-8` | ChaCha20: quantum-resistant (`ChaCha/8` is `unknown`) | the rounds |
| `AES-256-GCM-GOSTR3411` | AES-256-GCM only | an unrated digest |
| `ML-KEM-768-Salsa20` | ML-KEM-768 only | an unrated cipher |

No real product name of this kind was found, so it is low, but the stated rule is false. Fix: use the check of numbers and fillers that the post-quantum names have, or state the exception.

### V4-3, low, older: a quote in a Lua block hides a server block on one line
`conf3/s3`: `content_by_lua_block { ngx.say('key "' .. k) }`, then `server { listen 443 ssl; ssl_protocols SSLv3; ssl_ciphers RC4-SHA; }` on one line, then any later `"`. No finding, scan complete, exit 0, in both versions. With one directive per line (`conf3/s4`) all is found. nginx reads Lua blocks with their own lexer (from memory). Fix: skip `*_by_lua_block` to its closing brace, or count a multi-line quote that contains a wanted name as unread.

### V4-4, low, older: settings of files that count as read are silent
`default_md = md5` and `default_bits = 1024` in `openssl.cnf` (`conf2/a_md`); `cipher BF-CBC` and `auth MD5` of OpenVPN in `server.conf` (`conf2/b_ovpn2`); `ike=3des-md5-modp768!` in `ipsec.conf` (`conf2/c_ipsec`). No finding, no warning, `complete: true`. The README promises only protocol versions, suites and groups for `openssl.cnf`, so this is a gap and not a false claim. Fix: read `default_md` and `default_bits`; count the others as unread.

### V4-5, low: `identify_all` is quadratic in the distinct names of a list
`out.contains(&a)` in `names.rs`. One 850 KB string with 88,976 names takes 47 s when the function is called directly. No path from a scanned file was found: a JavaScript and a Java file with that string took 0.1 s. Age not checked. Fix: a set.

### V4-6, low, older: pre-hash ML-DSA with a short digest is safe
`id-hash-ml-dsa-87-with-sha256` and `HashML-DSA-87-with-SHA224` are quantum-resistant. The comment in `post_quantum` says FIPS 204 asks for a digest as strong as the set, but only broken digests are checked. From memory of FIPS 204 section 5.4. Fix: compare the digest's strength with the set.

### V4-7, info: OpenSSL cipher lists are read more simply than OpenSSL reads them
`HIGH:RC4-SHA:!RC4` reports RC4, which `!RC4` removes, and `+RC4` counts as offered though it only moves suites. Both report too much, not too little. `@SECLEVEL=0` alone is dropped without a note. `SSLProtocol TLSv1 TLSv1.2` reports TLS 1.0, though httpd keeps only the last unsigned value (from memory). `AEGIS`, `Ascon` and `Salsa20` have the primitive `block-cipher`, which is wrong but does not change their status.

## The snapshot rows

| Rows | Result | Basis |
|---|---|---|
| Curves: 83 entries, OID, strength | 79 agree with the local OpenSSL 3.0.13 (OID to name, order size to strength by SP 800-57 Table 2, half the order below 160 bits). SM2 and the two Oakley groups have no OID here, and their strength is right. FRP256v1 is not in OpenSSL | script `curves.py` |
| Curves below 112 bits are broken | right as "disallowed" | SP 800-131A, memory |
| SLH-DSA .20 to .31, HashSLH-DSA .35 to .46, SHA-3 .7 to .10, SHAKE .11 and .12 | right | NIST register, memory |
| Levels of SLH-DSA, ML-DSA composites, ML-KEM hybrids | right | FIPS 203 to 205, memory |
| `ChaCha20` alone, new as quantum-resistant, level 5 | acceptable: a 256-bit key, as AES-256-CTR. The `REVIEW-NEEDED` line and the entry in REVIEW_STATUS.md exist | RFC 8439, memory |
| `HMAC-RIPEMD-160`, broken to reduced-margin | acceptable: HMAC does not need collision resistance. RIPEMD-160 is not a NIST algorithm | memory |
| `PBKDF2` and `HKDF` without a digest to `unknown`; `sntrup4591761` to level 0; ECB broken for all ciphers | right, and all more careful than before | RFC 8018, RFC 5869, SP 800-38A, memory |
| Draft Kyber, Dilithium, SPHINCS+, Falcon and their hybrids: reduced-margin, level 0 | right | memory |
| LMS and XMSS `unknown` | careful; SP 800-208 approves them, and the code says why | memory |
| Ed25519, Ed448, EdDSA, and composites with them | quantum-vulnerable alone, hybrid with ML-DSA. No status changed | RFC 8032 |

The 13 tests of `classification_snapshot` pass, so both files match the code. FN-DSA stays quantum-resistant; that is an unchanged row and an open point of the owner.

## Old findings

| Finding | Result | Check |
|---|---|---|
| C1b-1 | fixed; V4-3 is a rest | original input: RC4 and SSLv3 found, `--fail-on low` and `medium` give 1 (pin: 0) |
| C1b-2 | fixed, but the fix brought V4-1 | nginx, Apache and OpenSSL values over lines |
| C1b-3 | fixed | `sshd_config.d/50-legacy.conf`: four algorithms (pin: none) |
| C1b-4 | fixed | `AES256-GCM-SHA384:AES128-GCM-SHA256` fails `--fail-on medium` (pin: passes) |
| C1b-5 | partly | the names of the report are fixed; the general rule is not (V4-2) |
| C1b-6 | fixed | `ML-KEM-2048`, `ML-DSA-2`, `-draft`, `-none` are unknown |
| C1b-7 | fixed for broken and weak parts | unrated parts are still dropped (V4-2) |
| C1b-8 | fixed | digest and curve OIDs and full rows are in the snapshot; the author's five mutations were not repeated |
| C1b-9 | fixed | `all -SSLv3`, `grpc_ssl_ciphers`, `ssl_conf_command MinProtocol`; HAProxy, MySQL and LDAP settings make the scan incomplete |
| C1b-10 | fixed | SM4, Camellia, ARIA |
| C1b-11 | fixed for the forms tried | Java, C, PHP, Ruby, Python, one call each |
| C1b-12 | fixed; the FN-DSA and sntrup status is left to the owner | names of the report |

## What held

- All 158 suites that OpenSSL 3.0.13 prints for `ALL:COMPLEMENTOFALL` have the right key exchange, authentication and cipher; NULL, export, anonymous and MD5 suites are broken or vulnerable.
- 226 further names were compared with the pinned version. No name became safer without cause.
- 14 of 18 large inputs (0.6 to 0.9 MB) finish in 2.6 s or less; the other four are V4-1. No crash.
- A byte order mark, CR line ends, templates and variables: read, or the scan is incomplete, except a byte order mark before the first nginx directive, which nginx rejects too (from memory).

## Not checked

nginx, httpd and sshd were not run. The standards were not opened; "memory" marks this. The author's mutation tests were not repeated. `source.rs` was tried with a few calls only.

## Lead's check
- The lead read every changed row of `classification.txt` that says quantum-resistant and agrees, also from memory: the OIDs of SLH-DSA, HashSLH-DSA and SHA-3 are the registered ones.
- V4-4 is confirmed: `default_md = md5` and `default_bits = 1024` in `openssl.cnf` give no finding, "complete" and exit 0. It stays low only because the README names what is read in this file. It deserves an early fix: the file and the setting are ordinary.
- V4-1 is confirmed: 68 KB of nginx text with 7,500 names on a second line takes 6.0 s, and 0.01 s in the previous candidate. A list whose names all mean one algorithm is fast (570 KB, 0.1 s).
