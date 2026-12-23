# C1: the classification snapshot (G-CRYPTO)

AI review. Reviewers and author are AI models, possibly of the same family, so they can share blind spots. Reviewer reports: [C1-r1](reviewers/C1-r1.md) (cryptographer, whole table), [C1-r2](reviewers/C1-r2.md) (standards engineer, whole table), [C1-adv](reviewers/C1-adv.md) (adversary, 1,056 identifiers). None saw another's result.

| Path | SHA-256 | Verdict |
|---|---|---|
| `crates/aegisq-core/tests/snapshots/classification.txt` | `493e874371c7a44faed565ebd21b195eaf26a65011c75877cf9d44c0185e46f6` | **changes requested** (3 of 3) |

What held: every OID column and all `from_oid` rows are right (r1 compared the NIST arc with the CSOR page by script). The levels of ML-KEM, ML-DSA, SLH-DSA and AES are right, and so are the TLS groups and the AWS and Google key names with one exception (C1-F13). The status groups `hybrid-pq`, `quantum-vulnerable`, `classically-broken` and `unknown` are right. HQC, BIKE, Classic McEliece, XMSS and X-Wing map to nothing, so to no false "safe".

The serious findings are in how names are read (`crates/aegisq-core/src/algorithm.rs`). The snapshot pins several of the wrong results as expected, so its content has to change too.

## Findings (consolidated)

| ID | Severity | Finding | Fix | Source |
|---|---|---|---|---|
| C1-F1 | **high** | OpenSSL suite names without a key-exchange prefix lose their RSA key exchange: `AES256-GCM-SHA384`, `AES128-SHA`, `DES-CBC3-SHA`, `RC4-MD5`. In OpenSSL these mean Kx=RSA, Au=RSA. The lead reproduced it: an nginx file with `ssl_ciphers AES256-GCM-SHA384:AES128-GCM-SHA256` scans as "0 need action", and `--fail-on medium` exits 0. The snapshot pins `AES128-SHA -> AES-128` | Recognise the OpenSSL form and add RSA; do the same for `ADH-`, `AECDH-`, `DH-DSS-`, `EDH+`, SRP, NULL | r1-1, r2-1, adv-1, adv-4 |
| C1-F2 | **high** | An OpenSSL 3.5 group list is misread. `DEFAULT:-X25519MLKEM768` removes the hybrid and is reported as offering it (reproduced by the lead). `X25519MLKEM768 / X25519` hides the classical fallback, `classical_offered: false`. Callers outside the gated paths: `protocols.rs:275`, `source.rs:511` | Parse `-`, `/`, `?`, `*` and `DEFAULT` as OpenSSL documents them; count an unknown form as not read | adv-2, r1-10 (low there) |
| C1-F3 | **high** (r1: medium) | When the public-key part of a name is unknown, the name falls through to its digest and becomes `quantum-resistant` (`algorithm.rs:912`): SSH `gss-group14-sha256-*`, Java `ECCDHwithSHA384KDF`, `SHA256withSM2`, `ECIESwithSHA256`, and `sha256RSA`, `DSAWithSHA256` in CBOMs | If a name with a digest has a rest that is not understood, give `unknown`, never the digest alone. Add these names | r1-2, r2-6, adv-3 |
| C1-F4 | medium | Single DES is dropped from suites, and the snapshot pins it: `EDH-RSA-DES-CBC-SHA -> FFDH, RSA, SHA-1` | Add DES. Fix together with F5, which hides it today | r1-3, r2-2, adv-6 |
| C1-F5 | medium | HMAC-SHA-1 in CBC suites is reported as broken SHA-1, score 100, against the project's own rule for HMAC-SHA-1. `PBKDF2WithHmacSHA1` and `HKDF-SHA1` likewise | Map the MAC of a suite to HMAC | r2-3, r1-11, adv-11 |
| C1-F6 | medium | UMAC-128 is `quantum-resistant`, but its key is a 128-bit AES key; AES-128 is `reduced-margin` in the same table | `reduced-margin` | r2-4, r1-5 |
| C1-F7 | medium | Draft Kyber, Dilithium and SPHINCS+ become the FIPS algorithms with their OIDs, and `X25519Kyber768Draft00` becomes `X25519MLKEM768`. They do not interoperate, and the draft versions are obsolete. A bare name gets a guessed parameter set | Own names for the drafts; no set when none is given | r2-5, r2-12, r1-7 |
| C1-F8 | medium | No finding, coverage "complete": Java `KeyPairGenerator.getInstance("EC")`, `ElGamal`, `XDH`, `MD2`, `RC2`, `SHA` (which is SHA-1) | Add them | adv-5, r2-13 |
| C1-F9 | low | `SHA-512/224` and `SHA-512/256` are read as SHA-512, level 5 | Own rows | all three |
| C1-F10 | low | SHA-224 and SHA3-224 have level 1, and SHAKE128 is `quantum-resistant` at too high a level; both reviewers cite NIST IR 8547 or the table's own rule | Correct the rows | r1-5, r2-8 |
| C1-F11 | low | `sha3-1` and `SHA3-84` still make algorithms that do not exist, `quantum-resistant` | Only the four SHA-3 sizes | r1-6 |
| C1-F12 | low | The classical half of P-521 hybrids and composite signatures is lost; `ecdsa-p256-mldsa44` becomes ML-DSA-65; brainpool t1, SM2 and P-256K become NIST curves | See the reports | adv-7, adv-8, adv-9 |
| C1-F13 | low | AWS `SYMMETRIC_DEFAULT` is SM4 in the China Regions, not AES-256-GCM (reasoned) | Say so in the finding | r1-9 |
| C1-F14 | low | FN-DSA is called standardised; no FIPS 206 is published | Correct the text | r1-8, r2-10 |
| C1-F15 | low | RSA-4096 and RSA-8192 have 140 and 192 classical bits; SP 800-56B r2 gives 152 and 200. Rows of `quantum-resistant` with level 0 contradict the meaning of 0 in CycloneDX | Correct, or state the source used | r2-9, r2-11 |

## The package's questions

1. **Are the 18 new mappings right?** Yes, all 18.
2. **`RSA-OAEP-512` and TLS scheme names as `RSA` of unknown size?** Yes.
3. **Does the scope of 2026-12-13 carry over?** Do not rely on it. This review covers the whole table at the new hash.

**O-1:** option (b), with the spellings generated from outside lists (IANA, OpenSSL, JCA, BouncyCastle), together with the scope text of (c). Option (a) alone would not have shown these defects. The table in [C1-adv](reviewers/C1-adv.md) is a start for such a list.

## Dissent

r1 gave F1 and F3 medium; r2 and the adversary gave F1 high. The lead takes high: a common configuration gives a wrong "nothing to do" and a passed gate. r1 gave F2 low because the caller is outside the gated file; the effect is the same.

## Not checked

Live probes with these names; the Azure and `terraform-tls` names at their source; the status of RC4, Blowfish, MD4, MD5 and DES, and the levels of ChaCha20-Poly1305 and BLAKE at a source (taken from knowledge); the correctness of any implementation. The adversary's names were chosen by hand, so more wrong ones are likely.
