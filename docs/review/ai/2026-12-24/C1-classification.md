# C1: the classification snapshots (G-CRYPTO), and how names are read

AI review. Reviewers and author are AI models, possibly of the same family, so they can share blind spots. Reviewer reports: [C1-r1](reviewers/C1-r1.md) and [C1-r2](reviewers/C1-r2.md) (cryptographers), [C1-adv](reviewers/C1-adv.md) (adversary, on the code behind the snapshots). None saw another's result.

| Path | SHA-256 | Verdict |
|---|---|---|
| `crates/aegisq-core/tests/snapshots/classification.txt` | `1743b731795965c069958c559f46833ccc32d47832aefd1d3370c7b02a905237` | **changes requested** (r2; r1 approved, see Dissent) |
| `crates/aegisq-core/tests/snapshots/spellings.txt` | `06b69f8b1be8e415c66b21710904cbffe583830378f2d7eea797fc4918afe13f` | **changes requested** (r1 and r2) |

**What held:** the rows themselves are right. No wrong OID, suite, level or strength was found. r2 compared by script against sources fetched on 2026-12-24: all 358 IANA TLS suites, the IANA groups, schemes and SSH names, 158 OpenSSL names, the NIST OIDs and NIST IR 8547 (final, October 2026). About 3,700 real names and 42,000 generated ones were tried as well.

## Findings (consolidated)

Files are `algorithm/names.rs`, `algorithm.rs` (core) and `protocols.rs`, `source.rs` (discovery) unless noted. **None of these four is a gated path.**

| ID | Severity | Finding | Fix | Source |
|---|---|---|---|---|
| C1b-1 | **high** | An nginx block on one line is read as its first word only. `server { listen 443 ssl; ssl_protocols SSLv3; ssl_ciphers RC4-SHA; }` gives no finding, a complete scan and exit 0 with `--fail-on low` (`protocols.rs:277-300`). Reproduced by the lead | Split nginx text at `;`, `{` and `}`, with quotes and comments | adv-1, r1 |
| C1b-2 | **high** | Values that go over several lines are lost: RC4 and 3DES on the second line of `ssl_ciphers`, Apache lines continued with a backslash (`protocols.rs:281-300`). Reproduced by the lead | As above; join continued lines first | adv-2 |
| C1b-3 | **high** | `sshd_config.d/50-legacy.conf` and `ssh_config.d/*.conf` are read as TLS: `diffie-hellman-group1-sha1`, `3des-cbc` and `hmac-md5` give nothing, and the file counts as analysed (`protocols.rs:20-31`). Reproduced by the lead | Let the directory choose the dialect | adv-3 |
| C1b-4 | medium | RSA key transport in a suite is judged as authentication. nginx with `AES256-GCM-SHA384:AES128-GCM-SHA256` passes `--fail-on medium`, and the safer `ECDHE-RSA-AES256-GCM-SHA384` fails it (`protocols.rs:32-40`). Reproduced by the lead | RSA is key establishment in a suite unless (EC)DHE is named | r1-9, adv-4 |
| C1b-5 | medium | Words the reader knows but no rule uses leave only the digest: `SHA256withGOST`, `SHA256with25519`, `SHA256withPSS`, `OAEPWithSHA-256AndMGF1Padding` read as SHA-256, quantum-resistant (`names.rs:223,305-308,340-348,1203`). The module header says a digest never speaks for a part that is not understood. Reproduced by the lead (GOST) | Treat them as a public-key part: RSA or `unknown` | all three |
| C1b-6 | medium (r2: low) | Sizes and marks that are not understood are ignored: `ML-KEM-2048`, `ML-DSA-2`, `ML-KEM-768-draft`, `mldsa65-none` are quantum-resistant (`names.rs:792,1270-1343`). Reproduced by the lead | `unknown` for a parameter set that does not exist | r1-1, r2-7 |
| C1b-7 | medium (r2: low) | A post-quantum name hides a broken part: `ML-KEM-768-RC4`, `MD5withMLDSA65` (`names.rs:993,1147,1285-1370`). No real product with such a name was found | Add any broken digest or cipher to the result | r1-2, r2-3, adv-15 |
| C1b-8 | medium | The snapshot test does not "fail on any drift", as REVIEW_GATES.md says. Five wrong changes pass it and the unit tests of the crate, for example MD5's OID read as SHA-256, and the OIDs of P-384 and P-521 exchanged. `hash_from_oid` is not in the snapshot, nor are curve OIDs; 127 algorithms in `spellings.txt` have no full row. The lead confirmed that the test never calls `hash_from_oid` | Render those three | r2-1 |
| C1b-9 | medium | `SSLProtocol all -SSLv3` reports no TLS 1.0 or 1.1, though a comment says that `all` includes them. Directives such as `SSLProxyProtocol`, `ssl_conf_command MinProtocol`, `grpc_ssl_ciphers` and `HostbasedAcceptedKeyTypes` are ignored in silence | Expand `all`; read these, or count them | adv-5, adv-6 |
| C1b-10 | medium | ECB is broken only for AES: `sm4-ecb` and `camellia-128-ecb` are low, and the mode is not shown (`algorithm.rs:550`) | Pass the mode on | adv-8 |
| C1b-11 | medium | Common calls to broken algorithms are silent: Java suites named `SSL_RSA_WITH_RC4_128_SHA`, C `EVP_des_ede3_ecb()` and `MD5_Init()`, PHP `hash('md5', …)`, Ruby `OpenSSL::Digest.new('MD5')`, PyCryptodome `MD5.new` (`source/vocab.rs:112`, `source.rs`). The accuracy report admits low recall but does not name these | Add rules | adv-9, adv-10 |
| C1b-12 | low | `sntrup4591761x25519-sha512` is hybrid at level 1; bare `PBKDF2` and `HKDF` are quantum-resistant; `SHAKE256-64` keeps level 5; ChaCha8, ChaCha12 and plain ChaCha20 are shown as ChaCha20-Poly1305; HMAC-RIPEMD160 is rated broken; `ML-KEM-768\|X25519` is read as the hybrid; some weak curves are only low; "REVIEW NEEDED" is never printed for `spellings.txt` | See the reports | r1-3 to 8, r2-4 to 8, adv-11 to 14 |

## The questions of the package

1. The new rows are right, except the status of sntrup4591761 (C1b-12).
2. **FN-DSA:** both cryptographers advise against `quantum-resistant` while no FIPS 206 is published. IR 8547 (final) says it is still in development, and Falcon, the same scheme, is `reduced-margin` here. This is the owner's decision.
3. IR 8547, Table 8, is read correctly.
4. The RSA and FFDH strengths match SP 800-56B r2. Keep them, and leave sizes without an estimate empty.
5. `reduced-margin` is right for the drafts. The text should say "superseded draft".
6. Inside `spellings.txt`: only the two names in C1b-12. Outside the list: yes (C1b-5 to 7).

## The findings of 2026-12-23

| Finding | Result | Why |
|---|---|---|
| C1-F2, F4, F5, F6, F9 to F13, F15 | fixed | Original names and variants |
| C1-F1 | **partly** | The names now give RSA, but the gate still passes (C1b-4) |
| C1-F3 | **partly** | Other names still fall through to their digest (C1b-5) |
| C1-F7 | **partly** | `ML-KEM-768-draft` (C1b-6) |
| C1-F8 | answer accepted | "Fixed in part", as the author says |
| C1-F14 | answer not accepted by the reviewers | FN-DSA; the owner decides |

## Dissent

- `classification.txt`: r1 approved it, because its rows are right. r2 asks for changes because of C1b-8. The lead follows r2: approving the file would approve a guarantee that the test does not give. The fix also changes the file.
- C1b-1 to 3, 9 and 11 are misses, not wrong classifications, and the old candidate had them too. They are listed here because the adversary of this unit found them. **`protocols.rs` is a parser of untrusted configuration with no gate**; the lead suggests that the owner makes it a gated path.

## Not checked

nginx, httpd and sshd were not run: that they accept the configurations rests on their documentation. Some OIDs outside NIST and the RFCs were checked from knowledge only.
