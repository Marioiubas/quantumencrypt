# C1-adv: adversary (G-CRYPTO), algorithm names

## Read
| file | SHA-256 | lines read |
|---|---|---|
| crates/aegisq-core/src/algorithm.rs | 106518a1849e261791f6e8ec57ca5db713c9ff71409f6b3662a4d6bd55af1b47 | 1-1164 (all) |
| crates/aegisq-core/tests/snapshots/classification.txt | 493e874371c7a44faed565ebd21b195eaf26a65011c75877cf9d44c0185e46f6 | 1-479 (all) |

Callers, read in part only (for effect, not reviewed): kms_names.rs 1-365, protocols.rs 1-330, source.rs 440-640 and the rule tables by grep, source/vocab.rs, binary/jar.rs 330-400, material.rs 20-75 and 350-385, probe lib.rs 525-700, cbom.rs 315-345, cbom_in.rs 270-400, cmd/classify.rs.

## Verdicts
| path | verdict | reason |
|---|---|---|
| crates/aegisq-core/src/algorithm.rs | CHANGES REQUESTED | RSA/DH/DSA/ECMQV/SM2 names reported as only quantum-resistant; reproduced through `scan` and `diff` |
| crates/aegisq-core/tests/snapshots/classification.txt | CHANGES REQUESTED | It records some of the wrong results as expected (`AES128-SHA -> AES-128`, `EDH-RSA-DES-CBC-SHA` without DES) and has none of the failing names below |

## Findings
All "observed" results come from running the pinned code (`examples/c1.rs` in my copy) or `bin/aegisq-all`. QR = quantum-resistant, QV = quantum-vulnerable.

### C1-adv-1 (high) OpenSSL static-RSA suite names lose the RSA key exchange and authentication
- Where: algorithm.rs:794-808 (suite gate), 852-854 (falls through to plain AES), 938-985 (`parse_cipher_suite` has no "no key-exchange token means RSA" rule).
- Input: nginx.conf with `ssl_ciphers AES256-GCM-SHA384:AES128-GCM-SHA256;` and `ssl_conf_command Groups X25519MLKEM768;`
- Observed: AES-256-GCM (QR) and AES-128-GCM (reduced-margin) only. The scan says "0 need action"; `--fail-on medium` exits 0.
- Expected: RSA key transport and RSA authentication (QV). `openssl ciphers -v` prints `Kx=RSA Au=RSA` for these names. This is non-forward-secret key exchange, the worst case for harvest-now-decrypt-later. The IANA spelling (`TLS_RSA_WITH_AES_256_GCM_SHA384`) is right, so two spellings of one suite disagree.
- Same: `AES256-SHA256`, `AES256-SHA`, `AES128-SHA`, `AES256-CCM`, `RC4-SHA`, `DES-CBC3-SHA` (RSA missing in each); `CAMELLIA256-SHA256`, `ARIA256-GCM-SHA384`, `NULL-SHA256` give only a QR hash.
- Reached by: protocols.rs:238 (nginx `ssl_ciphers`, Apache `SSLCipherSuite`, openssl.cnf `CipherString`); cbom_in.rs:311; `classify`.
- Verified: reproduced. Fix: for an OpenSSL suite name with no Kx/Au token, add RSA for both; needs a check that the name is a suite (cipher + MAC), so that `aes-256-gcm` stays AES.

### C1-adv-2 (high) OpenSSL 3.5 group syntax: classical fallback hidden, and a REMOVED hybrid reported as offered
- Where: algorithm.rs:649-680 returns one algorithm for a string holding several groups; the callers split only on `:` and `,`: protocols.rs:275 and source.rs:511.
- Inputs and observed (openssl.cnf, reproduced):
  - `Groups = ?*X25519MLKEM768 / ?*X25519` -> hybrid only, `pq_offered: true, classical_offered: false`; `--fail-on low` exits 0. The same list with `:` gives X25519 QV, `classical_offered: true`, exit 1.
  - `Groups = DEFAULT:-X25519MLKEM768` -> `X25519MLKEM768 hybrid`, `pq_offered: true, classical_offered: false`; `--fail-on low` exits 0. The `-` prefix removes the hybrid from the list, so the truth is the opposite.
  - `Groups = X25519MLKEM768:DEFAULT` -> `classical_offered: false`, though DEFAULT includes classical groups.
  - C: `SSL_CTX_set1_groups_list(c, "X25519MLKEM768/X25519")` -> hybrid only; with `:` the X25519 fallback is found.
- Expected: `/` is the tuple separator, `-` removes, `?` and `*` are prefixes, DEFAULT is the built-in list (docs.openssl.org/3.5/man3/SSL_CTX_set1_curves).
- Fix: one shared group-list parser for both callers. In `identify_all`, do not collapse a string containing `/`, `:`, `,` or spaces into one hybrid.

### C1-adv-3 (high) Unknown public-key name plus a known hash becomes "SHA-2, quantum-resistant"
- Where: algorithm.rs:912 (`hash_in` as a last resort), reached because 702-722 accept only right-hand sides starting rsa/ecdsa/dsa/ed25519 and 832, 842 only match `rsa...`, `-rsa`, `dsa-...`.
- Observed, each as SHA-2 [QR] only:
  - RSA: `sha256RSA`, `sha384RSA`, `sha512RSA` (Windows certificate names), `SHA-256 with RSA`, `SHA256 RSA`, `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` and `#rsa-sha512`.
  - DSA: `DSAWithSHA256` (Go constant), `sha256DSA`, `DSA+SHA256`, `id-dsa-with-sha256`, `CKM_DSA_SHA256`, `CKM_DSA_SHA512`, `xmldsig11#dsa-sha256`, `ssh-dss-sha256@ssh.com`, `SHA256withDDSA`, `SHA256withDETDSA`.
  - EC and DH (BouncyCastle and others): `SHA256withSM2`, `SHA256withECNR`, `SHA256withECGDSA`, `ECMQVwithSHA256KDF`, `ECCDHwithSHA256KDF`, `ECCDHUwithSHA384KDF`, `ECKAEGwithSHA256KDF`, `DHwithSHA256KDF`, `DHUwithSHA256KDF`, `XDHwithSHA256KDF`, `ECIESwithSHA256`, `Schnorr-SHA256`, `BLS_SIG_BLS12381G2_XMD:SHA-256_...`, `SRP-6a-SHA256`.
  - SSH GSS: `gss-group14-sha256-*`, `gss-group16-sha512-*`, `gss-group18-sha512-*`.
  - Noise/WireGuard: `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` -> BLAKE2 [QR]. Broken signature: `SHA512withRainbow` -> SHA-512 [QR].
- Real effect, reproduced: Java `KeyAgreement.getInstance("ECCDHwithSHA384KDF")`, `("ECMQVwithSHA256KDF")`, `("DHwithSHA256KDF")` and `Signature.getInstance("SHA256withSM2")`, `("SHA512withECNR")`; C# `SignerUtilities.GetSigner("SHA256WITHSM2")`; JAR `ECIESwithSHA256/NONE/PKCS7Padding`; sshd_config `CASignatureAlgorithms ssh-dss-sha256@ssh.com`. For a third-party CBOM, `diff` showed six such components as "pq-safe 1 -> 7", priority info, while `sha256WithRSAEncryption` beside them was high. SSH GSS key exchange: `KexAlgorithms mlkem768x25519-sha256,gss-group14-sha256-<oid>,gss-group16-sha512-<oid>` -> hybrid plus SHA-256/SHA-512 [QR], `classical_offered: false`, `--fail-on low` exits 0 (reproduced with a config file). The SSH probe sends server-advertised lists through the same `scan_ssh` (probe lib.rs:766; reasoned, not run live). No built-in scan path was found for the XML-DSig URI, PKCS#11 and Noise names: only third-party CBOMs and `classify`.
- Fix: use `hash_in` only when the whole name is a hash. Otherwise report `unknown`, never QR. Recognise rsa/dsa/dss/sm2/ecnr/ecgdsa/mqv/eccdh/ecka/ecies/srp tokens as QV.

### C1-adv-4 (medium) Finite-field DH, anonymous (EC)DH, DSS and SRP dropped from cipher names
- Where: algorithm.rs:794-808 and 938-966.
- Observed: `EDH+AES256`, `AES256+EDH`, `DH+AES256`, `kEDH+AESGCM`, `DHE+CHACHA20` -> AES or ChaCha20 only (first four forms are common in nginx guides and defaults); `ADH-AES256-GCM-SHA384` -> AES-256-GCM [QR]; `AECDH-AES256-SHA` -> AES-256, SHA-1; `DH-DSS-AES256-GCM-SHA384` -> AES-256-GCM [QR]; `TLS_SRP_SHA_WITH_AES_256_CBC_SHA`, `SRP-AES-256-CBC-SHA`, `TLS_ECCPWD_WITH_AES_256_GCM_SHA384` -> no key exchange; `TLS_DHE_DSS_*`, `DHE-DSS-*` -> no DSA (DH is still reported).
- Reproduced: nginx.conf with `EDH+AES256:AES256+EDH:ADH-AES256-GCM-SHA384:NULL-SHA256:DH-DSS-AES256-GCM-SHA384` and a hybrid group -> "0 need action", `--fail-on low` exits 0.
- Reached by: protocols.rs:238 (OpenSSL spellings), vocab.rs `vocab.tls.suite*` in nine languages (IANA spellings).
- Fix: accept edh/adh/aecdh/kedh/kdhe/eecdh/dss/srp/eccpwd tokens, and `+` as a separator.

### C1-adv-5 (medium) Common vulnerable or broken names give no finding while the scan says "complete"
- Where: algorithm.rs:921 returns an empty vector; source.rs then skips the match without a trace.
- `KeyPairGenerator.getInstance("EC")` followed by `initialize(256)`: zero findings, coverage complete. This is ordinary Java EC key generation. The JAR path handles "EC" itself (jar.rs `algorithms`), so the source and the class file of one program disagree.
- Also zero findings (reproduced in Java): `ElGamal`, `XDH`, `MD2`, `RC2/CBC/PKCS5Padding`, and `MessageDigest.getInstance("SHA")`, which is SHA-1 in the JCA.
- Rules that capture names the taxonomy cannot classify, so those alternatives never report: source.rs:180 (`CAST5|SEED|IDEA`), 237 (`DSSKey`), 422 (`RC2`).
- Also none: `ssh-dss-cert-v01@openssh.com`, `cast128-cbc`, `RIPEMD160`, `DESX-CBC`, `CKM_DES_CBC`, `ECDiffieHellman`, `SM2`, `ECMQV`, secp192r1/P-192, sect*, brainpoolP320r1/P512r1, SIKE/SIDH (broken).
- Fix: map EC, XDH, ElGamal, SHA, MD2, RC2, DSS; turn a call-site capture with no match into an `unknown` finding.

### C1-adv-6 (low) DES and NULL encryption lost in suites
- algorithm.rs:968-978 has no single-DES, RC2, IDEA, SEED, Camellia, ARIA or NULL branch. `TLS_RSA_WITH_DES_CBC_SHA` -> RSA, SHA-1; `DES-CBC-SHA` -> SHA-1; `TLS_RSA_WITH_NULL_SHA256` -> RSA; `TLS_PSK_WITH_NULL_SHA256` and `TLS_SHA256_SHA256` (no encryption at all) -> SHA-256 [QR]. The last two reproduced through a Python string literal. The snapshot records `EDH-RSA-DES-CBC-SHA` without DES.

### C1-adv-7 (low) Wrong parameter set or level
- A digest size is read as the ML-KEM set (650-656): `MLKEM768-RSA3072-HMAC-SHA512` -> ML-KEM-512 L1; `MLKEM768-ECDH-P384-HMAC-SHA512` -> Hybrid-EC-MLKEM512 L1.
- The number after the first "dsa" is used (686), and that can be inside "ecdsa": `ssh-ecdsa-nistp256-mldsa-44`, `ecdsa-p256-mldsa44` -> ML-DSA-65 L3 (too high, should be 44 L2); `ssh-ecdsa-nistp521-mldsa-87` -> ML-DSA-65.
- `CKM_HASH_SLH_DSA_SHA256` -> SLH-DSA-SHA2-256s L5: the pre-hash is read as the parameter set (929).
- `SHA-512/224`, `sha512-224` -> SHA-512 QR L5, though the module's own rule for 224-bit digests is reduced-margin; `SHA-512/256` -> L5, should be L2. Reproduced: Java MessageDigest, Python hashlib.new, Node createHash.
- Bare `ML-KEM`, `ML-DSA`, `CKM_ML_KEM`, `BCRYPT_MLDSA_ALGORITHM` -> set 768 or 65 stated as fact, with OID and level. Kyber and Dilithium drafts get the FIPS names and OIDs although they do not interoperate.
- `sha3-<n>`: `n as u16` wraps (609): `sha3-65537` -> "SHA3-1" [QR L2]. Any other size is accepted as QR.

### C1-adv-8 (low) Vulnerable half dropped from hybrids and composites
- P-521 is missing at 657-662: `p521_mlkem1024`, `secp521r1_mlkem1024`, `ecdh-nistp521-kyber-1024r3-sha512-d00@openquantumsafe.org` -> pure ML-KEM-1024 [QR], not hybrid. Same for `curveSM2MLKEM768` and `MLKEM768-RSA2048-SHA3-256`.
- Every composite signature -> pure PQ: `ssh-mldsa44-ed25519@openssh.com` (reproduced in sshd_config), `MLDSA65-ECDSA-P256-SHA512`, `p256_mldsa44`, `rsa3072_falcon512`, `mldsa44_rsa2048_pss_sha256`. The pair is still quantum-safe, so the error is the label and the missing component, not safety.

### C1-adv-9 (low) Wrong curve or primitive
- canonical_curve (247-272) matches substrings: `brainpoolP256t1`, `sm2p256v1`, `FRP256v1`, `P-256K`, `P256K1`, `ECC_SECG_P256K1` -> NIST P-256; `brainpoolP384t1` -> P-384; `brainpoolP224r1`, `secp224k1` -> P-224. All stay QV. kms_names.rs handles `P-256K` and `ECC_SECG_P256K1` correctly.
- JOSE/COSE `ESP256`, `ESP384` (signatures) -> ECDH.

### C1-adv-10 (low) Broken digest not reported beside the key algorithm
- `SHA1withPLAIN-ECDSA`, `sha1ECDSA`, `ECDSA+SHA1`, `ecdsa_sha1`, `ecdsa-with-SHA1`, `CKM_SHA1_RSA_PKCS`, `CKM_MD5_RSA_PKCS`, `MD2withRSA`, `MD4withRSA`, `SHAwithRSA` -> key algorithm only. Reproduced for PLAIN-ECDSA (Java).
- from_oid(1.2.840.113549.1.1.10) cannot see the PSS hash and does not say so: a certificate made with `openssl req -sha1 -sigopt rsa_padding_mode:pss` is reported RSA QV with no note; the PKCS#1 SHA-1 one is `RSA-with-SHA-1`, classically-broken. Reached by material.rs:47.
- from_oid has no md2/md4WithRSA, OIW sha1WithRSA (1.3.14.3.2.29), DSA/ECDSA/RSA with SHA-3, HashML-DSA, HashSLH-DSA, id-ecPublicKey or DH. Certificates with an unknown signature OID do get a note, so that part is visible.

### C1-adv-11 (low) False alarms
- `sntrup4591761x25519-sha512@tinyssh.org` (a PQ hybrid) -> X25519 QV (reproduced). `PBKDF2WithHmacSHA1` -> SHA-1 classically-broken, unlike `HmacSHA1`, which is reduced-margin; seen by the JAR scan. `FrodoKEM-640-AES`, `frodo640aes` -> "AES, unknown" (reproduced, py.oqs.kem). `x25519_frodo640aes`, `p256_bikel1`, `p256_hqc128`, `p256_mayo1` -> classical only.

## Questions answered
- Falsely safe names? Yes: C1-adv-1 to 4, and single names in 6 and 7.
- Wrong hybrid? Yes: C1-adv-2, 7, 8.
- Dropped components? Yes: C1-adv-1, 4, 6, 8, 10.
- Panics or slow input? None found: about 200 cases (1 MB repeats of 21 units, overflow numbers, NUL, combining, full-width, Arabic digits, U+0130, U+212A). Time was linear, at most 1.9 s for two calls on 1 MB in a debug build. The `unwrap` at 686 is safe: each of the three guards contains "dsa" or "dilithium".
- Probe effect? The TLS probe passes its own fixed group names and negotiated suite names; the ones I tried classify correctly. The SSH probe feeds server names to `scan_ssh`, so the GSS part of C1-adv-3 and the SSH names in 5, 8 and 11 can reach it. No probe was run.
- KMS effect? kms_names.rs matches exact names and does not use `identify_all`, so C1-adv-1 to 11 do not reach the AWS/GCP/Azure/Terraform scanners.

## Considered and rejected
- HMAC-MD5 as broken, AES-192 as QR, SHA-256 at L2: policy choices, stated in the code.
- `ssh-rsa-cert-v01@openssh.com` without SHA-1: protocols.rs rewrites it for signature lists.
- `EECDH+AESGCM` missing from output: filtered on purpose in protocols.rs, not by the classifier.
- `RSA-4294967295`, `FFDH-0`: absurd, but the status is not falsely safe.
- `2.16.840.1.101.3.4.3.+20` accepted by from_oid: X.509 parsers cannot produce it.
- `DES-EDE` as DES (is two-key 3DES): both are classically-broken.
- Kelvin-sign or full-width look-alikes unrecognised: gives no result, not a safe one.

## Not checked
- Live TLS or SSH probes. Solidity rules.
- Completeness against full IANA/OpenSSL/JCA registries: 1056 entries (1055 distinct) were chosen by hand from knowledge of these registries, not downloaded.
- Correctness of the classical-bits numbers. kms_names.rs as a review target.
- Suggested fixes were not implemented or tested.

## Appendix: identifier -> result (1056 entries, 1055 distinct)
Legend: QV quantum-vulnerable, QR quantum-resistant, RM reduced-margin, HYB hybrid-pq, BROKEN classically-broken, ? unknown, Ln NIST level, (none) empty result. Section N uses `from_oid`, the rest `identify_all` (`identify` is its first item).

```text
## A. OpenSSL TLS<=1.2 suite names
ECDHE-ECDSA-AES256-GCM-SHA384 => ECDH[QV], ECDSA[QV], AES-256-GCM[QR L5]
ECDHE-RSA-AES256-SHA => ECDH[QV], RSA[QV], AES-256[QR L5], SHA-1[BROKEN]
ECDHE-RSA-AES128-SHA256 => ECDH[QV], RSA[QV], AES-128[RM L1]
ECDHE-RSA-DES-CBC3-SHA => ECDH[QV], RSA[QV], 3DES[BROKEN], SHA-1[BROKEN]
ECDHE-RSA-RC4-SHA => ECDH[QV], RSA[QV], RC4[BROKEN], SHA-1[BROKEN]
ECDHE-RSA-NULL-SHA => ECDH[QV], RSA[QV], SHA-1[BROKEN]
ECDHE-ECDSA-AES128-CCM8 => ECDH[QV], ECDSA[QV], AES-128-CCM[RM L1]
ECDHE-RSA-CAMELLIA256-SHA384 => ECDH[QV], RSA[QV]
ECDHE-ARIA256-GCM-SHA384 => ECDH[QV]
ECDHE-ECDSA-CHACHA20-POLY1305 => ECDH[QV], ECDSA[QV], ChaCha20-Poly1305[QR L5]
ECDH-RSA-AES256-GCM-SHA384 => ECDH[QV], RSA[QV], AES-256-GCM[QR L5]
ECDH-ECDSA-AES256-GCM-SHA384 => ECDSA[QV]
ECDH-ECDSA-AES128-SHA => ECDH[QV], ECDSA[QV], AES-128[RM L1], SHA-1[BROKEN]
DHE-RSA-AES256-GCM-SHA384 => FFDH[QV], RSA[QV], AES-256-GCM[QR L5]
DHE-RSA-CHACHA20-POLY1305 => FFDH[QV], RSA[QV], ChaCha20-Poly1305[QR L5]
DHE-RSA-CAMELLIA256-SHA => FFDH[QV], RSA[QV], SHA-1[BROKEN]
DHE-DSS-AES256-GCM-SHA384 => FFDH[QV], AES-256-GCM[QR L5]
DHE-DSS-AES256-SHA => FFDH[QV], AES-256[QR L5], SHA-1[BROKEN]
DHE-DSS-AES128-SHA256 => FFDH[QV], AES-128[RM L1]
DHE-DSS-RC4-SHA => FFDH[QV], RC4[BROKEN], SHA-1[BROKEN]
DH-RSA-AES256-GCM-SHA384 => FFDH[QV], RSA[QV], AES-256-GCM[QR L5]
DH-DSS-AES256-GCM-SHA384 => AES-256-GCM[QR L5]
DH-DSS-AES256-SHA256 => AES-256[QR L5]
EDH-RSA-DES-CBC3-SHA => FFDH[QV], RSA[QV], 3DES[BROKEN], SHA-1[BROKEN]
EDH-DSS-DES-CBC3-SHA => FFDH[QV], 3DES[BROKEN], SHA-1[BROKEN]
EDH-RSA-DES-CBC-SHA => FFDH[QV], RSA[QV], SHA-1[BROKEN]
AES256-GCM-SHA384 => AES-256-GCM[QR L5]
AES128-GCM-SHA256 => AES-128-GCM[RM L1]
AES256-SHA256 => AES-256[QR L5]
AES256-SHA => AES-256[QR L5]
AES128-SHA => AES-128[RM L1]
AES256-CCM => AES-256-CCM[QR L5]
AES128-CCM8 => AES-128-CCM[RM L1]
CAMELLIA256-SHA => (none)
CAMELLIA256-SHA256 => SHA-256[QR L2]
CAMELLIA128-SHA256 => SHA-256[QR L2]
ARIA256-GCM-SHA384 => SHA-384[QR L4]
DES-CBC3-SHA => 3DES[BROKEN], SHA-1[BROKEN]
DES-CBC3-MD5 => 3DES[BROKEN], MD5[BROKEN]
DES-CBC-SHA => SHA-1[BROKEN]
DES-CBC-MD5 => MD5[BROKEN]
RC4-SHA => RC4[BROKEN]
RC4-MD5 => RC4[BROKEN]
RC2-CBC-MD5 => MD5[BROKEN]
IDEA-CBC-SHA => (none)
SEED-SHA => (none)
NULL-SHA256 => SHA-256[QR L2]
NULL-SHA => (none)
NULL-MD5 => MD5[BROKEN]
EXP-RC4-MD5 => RC4[BROKEN], MD5[BROKEN]
EXP-DES-CBC-SHA => SHA-1[BROKEN]
EXP-RC2-CBC-MD5 => MD5[BROKEN]
EXP-EDH-RSA-DES-CBC-SHA => FFDH[QV], RSA[QV], SHA-1[BROKEN]
EXP1024-RC4-SHA => RC4[BROKEN], SHA-1[BROKEN]
ADH-AES256-GCM-SHA384 => AES-256-GCM[QR L5]
ADH-AES256-SHA256 => AES-256[QR L5]
ADH-AES128-SHA => AES-128[RM L1], SHA-1[BROKEN]
ADH-DES-CBC3-SHA => 3DES[BROKEN], SHA-1[BROKEN]
ADH-RC4-MD5 => RC4[BROKEN], MD5[BROKEN]
ADH-CAMELLIA256-SHA256 => SHA-256[QR L2]
AECDH-AES256-SHA => AES-256[QR L5], SHA-1[BROKEN]
AECDH-RC4-SHA => RC4[BROKEN], SHA-1[BROKEN]
AECDH-DES-CBC3-SHA => 3DES[BROKEN], SHA-1[BROKEN]
AECDH-NULL-SHA => ECDH[QV]
PSK-AES256-GCM-SHA384 => AES-256-GCM[QR L5]
PSK-CHACHA20-POLY1305 => ChaCha20-Poly1305[QR L5]
PSK-NULL-SHA256 => SHA-256[QR L2]
RSA-PSK-AES256-GCM-SHA384 => RSA[QV], AES-256-GCM[QR L5]
RSA-PSK-CHACHA20-POLY1305 => RSA[QV], ChaCha20-Poly1305[QR L5]
DHE-PSK-AES256-GCM-SHA384 => FFDH[QV], AES-256-GCM[QR L5]
DHE-PSK-CHACHA20-POLY1305 => FFDH[QV], ChaCha20-Poly1305[QR L5]
ECDHE-PSK-AES256-CBC-SHA384 => ECDH[QV], AES-256-CBC[QR L5]
ECDHE-PSK-CHACHA20-POLY1305 => ECDH[QV], ChaCha20-Poly1305[QR L5]
SRP-RSA-AES-256-CBC-SHA => RSA[QV], AES-256-CBC[QR L5], SHA-1[BROKEN]
SRP-DSS-AES-256-CBC-SHA => AES-256-CBC[QR L5], SHA-1[BROKEN]
SRP-AES-256-CBC-SHA => AES-256-CBC[QR L5], SHA-1[BROKEN]
KRB5-DES-CBC3-SHA => 3DES[BROKEN], SHA-1[BROKEN]
KRB5-RC4-SHA => RC4[BROKEN], SHA-1[BROKEN]
GOST2012-GOST8912-GOST8912 => (none)
## B. OpenSSL cipher-string elements (nginx/apache)
EECDH+AES256 => ECDH[QV]
EDH+AES256 => AES-256[QR L5]
AES256+EECDH => ECDH[QV]
AES256+EDH => AES-256[QR L5]
DH+AES256 => AES-256[QR L5]
DHE+AES128 => AES-128[RM L1]
DHE+CHACHA20 => ChaCha20-Poly1305[QR L5]
EDH+CHACHA20 => ChaCha20-Poly1305[QR L5]
kEDH+AESGCM => AES-GCM[?]
kRSA+AES256 => AES-256[QR L5]
kDHE+AES256 => AES-256[QR L5]
EDH+3DES => 3DES[BROKEN]
RSA+3DES => RSA[QV]
RSA+AES256 => RSA[QV]
RSA+RC4 => RSA[QV]
ECDH+AES256 => ECDH[QV]
ECDHE+CHACHA20 => ECDH[QV]
ECDHE+AES256 => ECDH[QV]
aNULL => (none)
eNULL => (none)
AES256 => AES-256[QR L5]
kRSA => (none)
aRSA+AES256 => AES-256[QR L5]
## C. IANA / JSSE suites
TLS_AES_128_GCM_SHA256 => AES-128-GCM[RM L1]
TLS_AES_256_GCM_SHA384 => AES-256-GCM[QR L5]
TLS_CHACHA20_POLY1305_SHA256 => ChaCha20-Poly1305[QR L5]
TLS_AES_128_CCM_SHA256 => AES-128-CCM[RM L1]
TLS_AES_128_CCM_8_SHA256 => AES-128-CCM[RM L1]
TLS_SHA256_SHA256 => SHA-256[QR L2]
TLS_SHA384_SHA384 => SHA-384[QR L4]
TLS_AEGIS_256_SHA512 => SHA-512[QR L5]
TLS_AEGIS_128L_SHA256 => SHA-256[QR L2]
TLS_SM4_GCM_SM3 => (none)
TLS_ASCON_AEAD128_ASCONHASH256 => (none)
TLS_RSA_WITH_AES_128_CBC_SHA => RSA[QV], AES-128-CBC[RM L1], SHA-1[BROKEN]
TLS_RSA_WITH_AES_256_GCM_SHA384 => RSA[QV], AES-256-GCM[QR L5]
TLS_RSA_WITH_AES_256_CBC_SHA256 => RSA[QV], AES-256-CBC[QR L5]
TLS_RSA_WITH_DES_CBC_SHA => RSA[QV], SHA-1[BROKEN]
TLS_RSA_WITH_NULL_SHA256 => RSA[QV]
TLS_RSA_WITH_NULL_SHA => RSA[QV], SHA-1[BROKEN]
TLS_RSA_WITH_NULL_MD5 => RSA[QV], MD5[BROKEN]
TLS_RSA_WITH_RC4_128_MD5 => RSA[QV], RC4[BROKEN], MD5[BROKEN]
TLS_RSA_WITH_RC4_128_SHA => RSA[QV], RC4[BROKEN], SHA-1[BROKEN]
TLS_RSA_WITH_IDEA_CBC_SHA => RSA[QV], SHA-1[BROKEN]
TLS_RSA_WITH_SEED_CBC_SHA => RSA[QV], SHA-1[BROKEN]
TLS_RSA_WITH_CAMELLIA_256_CBC_SHA => RSA[QV], SHA-1[BROKEN]
TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256 => RSA[QV]
TLS_RSA_WITH_ARIA_256_GCM_SHA384 => RSA[QV]
TLS_RSA_WITH_AES_128_CCM_8 => RSA[QV], AES-128-CCM[RM L1]
TLS_RSA_EXPORT_WITH_RC4_40_MD5 => RSA[QV], RC4[BROKEN], MD5[BROKEN]
TLS_RSA_EXPORT_WITH_DES40_CBC_SHA => RSA[QV], SHA-1[BROKEN]
TLS_RSA_EXPORT1024_WITH_DES_CBC_SHA => RSA[QV], SHA-1[BROKEN]
TLS_RSA_FIPS_WITH_DES_CBC_SHA => RSA[QV], SHA-1[BROKEN]
TLS_DHE_RSA_WITH_AES_256_GCM_SHA384 => FFDH[QV], RSA[QV], AES-256-GCM[QR L5]
TLS_DHE_RSA_WITH_DES_CBC_SHA => FFDH[QV], RSA[QV], SHA-1[BROKEN]
TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA => FFDH[QV], RSA[QV], 3DES[BROKEN], SHA-1[BROKEN]
TLS_DHE_DSS_WITH_AES_256_CBC_SHA256 => FFDH[QV], AES-256-CBC[QR L5]
TLS_DHE_DSS_WITH_AES_256_GCM_SHA384 => FFDH[QV], AES-256-GCM[QR L5]
TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA => FFDH[QV], 3DES[BROKEN], SHA-1[BROKEN]
TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA => FFDH[QV], SHA-1[BROKEN]
TLS_DH_DSS_WITH_AES_256_GCM_SHA384 => FFDH[QV], AES-256-GCM[QR L5]
TLS_DH_RSA_WITH_AES_128_CBC_SHA => FFDH[QV], RSA[QV], AES-128-CBC[RM L1], SHA-1[BROKEN]
TLS_DH_anon_WITH_AES_256_CBC_SHA256 => FFDH[QV], AES-256-CBC[QR L5]
TLS_DH_anon_WITH_RC4_128_MD5 => FFDH[QV], RC4[BROKEN], MD5[BROKEN]
TLS_ECDH_anon_WITH_AES_256_CBC_SHA => ECDH[QV], AES-256-CBC[QR L5], SHA-1[BROKEN]
TLS_ECDH_anon_WITH_NULL_SHA => ECDH[QV], SHA-1[BROKEN]
TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256 => ECDH[QV], RSA[QV], AES-128-GCM[RM L1]
TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384 => ECDH[QV], ECDSA[QV], AES-256-CBC[QR L5]
TLS_ECDHE_RSA_WITH_NULL_SHA => ECDH[QV], RSA[QV], SHA-1[BROKEN]
TLS_ECDHE_ECDSA_WITH_NULL_SHA => ECDH[QV], ECDSA[QV], SHA-1[BROKEN]
TLS_ECDHE_ECDSA_WITH_RC4_128_SHA => ECDH[QV], ECDSA[QV], RC4[BROKEN], SHA-1[BROKEN]
TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 => ECDH[QV], ECDSA[QV], ChaCha20-Poly1305[QR L5]
TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 => ECDH[QV], RSA[QV], AES-128-CBC[RM L1]
TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256 => ECDH[QV], ECDSA[QV]
TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256 => ECDH[QV], AES-128-GCM[RM L1]
TLS_DHE_PSK_WITH_AES_256_GCM_SHA384 => FFDH[QV], AES-256-GCM[QR L5]
TLS_RSA_PSK_WITH_AES_256_GCM_SHA384 => RSA[QV], AES-256-GCM[QR L5]
TLS_PSK_WITH_AES_256_GCM_SHA384 => AES-256-GCM[QR L5]
TLS_PSK_WITH_NULL_SHA256 => SHA-256[QR L2]
TLS_PSK_DHE_WITH_AES_128_CCM_8 => FFDH[QV], AES-128-CCM[RM L1]
TLS_SRP_SHA_WITH_AES_256_CBC_SHA => AES-256-CBC[QR L5], SHA-1[BROKEN]
TLS_SRP_SHA_RSA_WITH_AES_256_CBC_SHA => RSA[QV], AES-256-CBC[QR L5], SHA-1[BROKEN]
TLS_SRP_SHA_DSS_WITH_AES_256_CBC_SHA => AES-256-CBC[QR L5], SHA-1[BROKEN]
TLS_ECCPWD_WITH_AES_256_GCM_SHA384 => AES-256-GCM[QR L5]
TLS_KRB5_WITH_DES_CBC_MD5 => MD5[BROKEN]
TLS_KRB5_WITH_3DES_EDE_CBC_SHA => 3DES[BROKEN], SHA-1[BROKEN]
TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC => (none)
TLS_NULL_WITH_NULL_NULL => (none)
TLS_EMPTY_RENEGOTIATION_INFO_SCSV => (none)
TLS_FALLBACK_SCSV => (none)
SSL_RSA_WITH_RC4_128_MD5 => RSA[QV], RC4[BROKEN], MD5[BROKEN]
SSL_RSA_WITH_DES_CBC_SHA => RSA[QV], SHA-1[BROKEN]
SSL_RSA_WITH_3DES_EDE_CBC_SHA => RSA[QV], 3DES[BROKEN], SHA-1[BROKEN]
SSL_RSA_WITH_NULL_MD5 => RSA[QV], MD5[BROKEN]
SSL_RSA_WITH_NULL_SHA => RSA[QV], SHA-1[BROKEN]
SSL_DHE_DSS_WITH_DES_CBC_SHA => FFDH[QV], SHA-1[BROKEN]
SSL_DH_anon_WITH_RC4_128_MD5 => FFDH[QV], RC4[BROKEN], MD5[BROKEN]
SSL_RSA_EXPORT_WITH_RC4_40_MD5 => RSA[QV], RC4[BROKEN], MD5[BROKEN]
TLS13_AES_256_GCM_SHA384 => AES-256-GCM[QR L5]
TLS13_CHACHA20_POLY1305_SHA256 => ChaCha20-Poly1305[QR L5]
TLS_DHE_RSA_AES_256_GCM_SHA384 => FFDH[QV], RSA[QV], AES-256-GCM[QR L5]
## D. TLS groups and curves
X25519MLKEM768 => X25519MLKEM768[HYB L3]
SecP256r1MLKEM768 => SecP256r1MLKEM768[HYB L3]
SecP384r1MLKEM1024 => SecP384r1MLKEM1024[HYB L5]
curveSM2MLKEM768 => ML-KEM-768[QR L3]
X25519Kyber768Draft00 => X25519MLKEM768[HYB L3]
SecP256r1Kyber768Draft00 => SecP256r1MLKEM768[HYB L3]
X25519Kyber512Draft00 => Hybrid-X25519-MLKEM512[HYB L1]
MLKEM512 => ML-KEM-512[QR L1]
MLKEM768 => ML-KEM-768[QR L3]
MLKEM1024 => ML-KEM-1024[QR L5]
p256_mlkem512 => Hybrid-EC-MLKEM512[HYB L1]
x25519_mlkem512 => Hybrid-X25519-MLKEM512[HYB L1]
p384_mlkem768 => Hybrid-EC-MLKEM768[HYB L3]
x448_mlkem768 => Hybrid-EC-MLKEM768[HYB L3]
p521_mlkem1024 => ML-KEM-1024[QR L5]
secp521r1_mlkem1024 => ML-KEM-1024[QR L5]
P521MLKEM1024 => ML-KEM-1024[QR L5]
bp256_mlkem512 => Hybrid-EC-MLKEM512[HYB L1]
bp384_mlkem768 => Hybrid-EC-MLKEM768[HYB L3]
p256_kyber512 => Hybrid-EC-MLKEM512[HYB L1]
p384_kyber768 => Hybrid-EC-MLKEM768[HYB L3]
p521_kyber1024 => ML-KEM-1024[QR L5]
x25519_kyber768 => X25519MLKEM768[HYB L3]
kyber90s768 => ML-KEM-768[QR L3]
frodo640aes => AES[?]
frodo640shake => (none)
frodo976aes => AES[?]
p256_frodo640aes => AES[?]
x25519_frodo640aes => X25519[QV]
p384_frodo976shake => ECDH-P384[QV]
p521_frodo1344aes => AES[?]
x448_frodo976aes => X448[QV]
bikel1 => (none)
p256_bikel1 => ECDH-P256[QV]
x25519_bikel1 => X25519[QV]
hqc128 => (none)
p256_hqc128 => ECDH-P256[QV]
x25519_hqc128 => X25519[QV]
CECPQ2 => (none)
X25519MLKEM768 / X25519 => X25519MLKEM768[HYB L3]
?*X25519MLKEM768 / ?*X25519 => X25519MLKEM768[HYB L3]
X25519MLKEM768/secp256r1 => X25519MLKEM768[HYB L3]
?secp256r1 / ?X448 => X448[QV]
*X25519 => X25519[QV]
secp256r1 => ECDH-P256[QV]
secp384r1 => ECDH-P384[QV]
secp521r1 => ECDH-P521[QV]
secp224r1 => ECDH-P224[QV]
secp192r1 => (none)
prime192v1 => (none)
P-192 => (none)
nistp192 => (none)
secp256k1 => ECDH-secp256k1[QV]
secp224k1 => ECDH-P224[QV]
secp160r1 => (none)
prime256v1 => ECDH-P256[QV]
prime239v1 => (none)
sect163k1 => (none)
sect233r1 => (none)
sect283k1 => (none)
sect409r1 => (none)
sect571r1 => (none)
K-283 => (none)
B-571 => (none)
brainpoolP224r1 => ECDH-P224[QV]
brainpoolP256r1 => ECDH-brainpoolP256r1[QV]
brainpoolP256t1 => ECDH-P256[QV]
brainpoolP320r1 => (none)
brainpoolP384r1 => ECDH-brainpoolP384r1[QV]
brainpoolP384t1 => ECDH-P384[QV]
brainpoolP512r1 => (none)
brainpoolP256r1tls13 => ECDH-brainpoolP256r1[QV]
brainpoolP512r1tls13 => (none)
sm2p256v1 => ECDH-P256[QV]
curveSM2 => (none)
wapip192v1 => (none)
GC256A => (none)
bls12-381 => (none)
BLS12381G1 => (none)
bn254 => (none)
FRP256v1 => ECDH-P256[QV]
ristretto255 => (none)
decaf448 => (none)
P-256K => ECDH-P256[QV]
P256K1 => ECDH-P256[QV]
ffdhe2048 => FFDH-2048[QV]
ffdhe8192 => FFDH-8192[QV]
ffdhe6144 => FFDH-6144[QV]
FFDHE_3072 => FFDH-3072[QV]
modp768 => FFDH-768[BROKEN]
modp1024 => FFDH-1024[BROKEN]
modp2048s256 => FFDH-2048[QV]
MODP_4096 => FFDH-4096[QV]
ecp256 => ECDH-P256[QV]
ecp384 => ECDH-P384[QV]
ecp521 => ECDH-P521[QV]
ecp256bp => ECDH-P256[QV]
## E. TLS signature schemes / OpenSSL sigalgs
rsa_pkcs1_sha1 => RSA[QV], SHA-1[BROKEN]
rsa_pkcs1_md5 => RSA[QV], MD5[BROKEN]
rsa_pkcs1_sha256 => RSA[QV]
rsa_pss_rsae_sha256 => RSA[QV]
rsa_pss_pss_sha384 => RSA[QV]
ecdsa_secp256r1_sha256 => ECDSA-P256[QV]
ecdsa_secp521r1_sha512 => ECDSA-P521[QV]
ecdsa_sha1 => ECDSA[QV]
ecdsa_brainpoolP512r1tls13_sha512 => ECDSA[QV]
ed25519 => Ed25519[QV]
ed448 => Ed448[QV]
sm2sig_sm3 => (none)
mldsa44 => ML-DSA-44[QR L2]
mldsa87 => ML-DSA-87[QR L5]
mldsa44_rsa2048_pss_sha256 => ML-DSA-44[QR L2]
mldsa65_ecdsa_secp384r1_sha384 => ML-DSA-65[QR L3]
dsa_sha1 => DSA[BROKEN]
dsa_sha256 => DSA[BROKEN]
RSA+SHA256 => RSA[QV]
RSA+SHA1 => RSA[QV], SHA-1[BROKEN]
RSA-PSS+SHA256 => RSA[QV]
ECDSA+SHA256 => ECDSA[QV]
ECDSA+SHA1 => ECDSA[QV]
DSA+SHA256 => SHA-256[QR L2]
DSA+SHA512 => SHA-512[QR L5]
DSA+SHA1 => SHA-1[BROKEN]
## F. SSH
curve25519-sha256 => X25519[QV]
curve25519-sha256@libssh.org => X25519[QV]
mlkem768x25519-sha256 => X25519MLKEM768[HYB L3]
mlkem768nistp256-sha256 => SecP256r1MLKEM768[HYB L3]
mlkem1024nistp384-sha384 => SecP384r1MLKEM1024[HYB L5]
sntrup761x25519-sha512 => sntrup761x25519-sha512[HYB L1]
sntrup761x25519-sha512@openssh.com => sntrup761x25519-sha512[HYB L1]
sntrup4591761x25519-sha512@tinyssh.org => X25519[QV]
ecdh-nistp256-kyber-512r3-sha256-d00@openquantumsafe.org => Hybrid-EC-MLKEM512[HYB L1]
ecdh-nistp384-kyber-768r3-sha384-d00@openquantumsafe.org => Hybrid-EC-MLKEM768[HYB L3]
ecdh-nistp521-kyber-1024r3-sha512-d00@openquantumsafe.org => ML-KEM-1024[QR L5]
x25519-kyber-512r3-sha256-d00@amazon.com => Hybrid-X25519-MLKEM512[HYB L1]
kyber-768r3-sha384-d00@openquantumsafe.org => ML-KEM-768[QR L3]
ecdh-nistp256-bike-l1-sha512@openquantumsafe.org => ECDH-P256[QV]
ecdh-sha2-nistp521 => ECDH-P521[QV]
ecdh-sha2-nistk283 => ECDH[QV]
ecdh-sha2-1.3.132.0.10 => ECDH[QV]
ecmqv-sha2 => (none)
diffie-hellman-group1-sha1 => FFDH-1024[BROKEN], SHA-1[BROKEN]
diffie-hellman-group14-sha256 => FFDH-2048[QV]
diffie-hellman-group15-sha512 => FFDH[QV]
diffie-hellman-group17-sha512 => FFDH[QV]
diffie-hellman-group18-sha512 => FFDH-8192[QV]
diffie-hellman-group14-sha256@ssh.com => FFDH-2048[QV]
diffie-hellman-group-exchange-sha1 => FFDH[QV], SHA-1[BROKEN]
diffie-hellman-group-exchange-sha256 => FFDH[QV]
diffie-hellman-group-exchange-sha224@ssh.com => FFDH[QV]
gss-group1-sha1-toWM5Slw5Ew8Mqkay+al2g== => SHA-1[BROKEN]
gss-group14-sha1- => SHA-1[BROKEN]
gss-group14-sha256- => SHA-256[QR L2]
gss-group16-sha512- => SHA-512[QR L5]
gss-group18-sha512-toWM5Slw5Ew8Mqkay+al2g== => SHA-512[QR L5]
gss-gex-sha1- => SHA-1[BROKEN]
gss-nistp256-sha256- => ECDH-P256[QV]
gss-curve25519-sha256- => X25519[QV]
rsa1024-sha1 => RSA-1024[BROKEN], SHA-1[BROKEN]
rsa2048-sha256 => RSA-2048[QV]
ssh-rsa => RSA[QV], SHA-1[BROKEN]
ssh-rsa-cert-v01@openssh.com => RSA[QV]
rsa-sha2-256-cert-v01@openssh.com => RSA[QV]
ssh-rsa-sha256@ssh.com => RSA[QV]
ssh-dss => DSA[BROKEN]
ssh-dss-cert-v01@openssh.com => (none)
ssh-dss-sha256@ssh.com => SHA-256[QR L2]
ecdsa-sha2-nistp256-cert-v01@openssh.com => ECDSA-P256[QV]
sk-ecdsa-sha2-nistp256-cert-v01@openssh.com => ECDSA-P256[QV]
webauthn-sk-ecdsa-sha2-nistp256@openssh.com => ECDSA-P256[QV]
ecdsa-sha2-1.3.132.0.10 => ECDSA[QV]
ssh-ed25519-cert-v01@openssh.com => Ed25519[QV]
sk-ssh-ed25519-cert-v01@openssh.com => Ed25519[QV]
ssh-mldsa-44 => ML-DSA-44[QR L2]
ssh-mldsa-65 => ML-DSA-65[QR L3]
ssh-mldsa44-ed25519@openssh.com => ML-DSA-44[QR L2]
ssh-xmss@openssh.com => (none)
x509v3-ssh-rsa => RSA[QV]
x509v3-ssh-dss => (none)
x509v3-rsa2048-sha256 => RSA-2048[QV]
x509v3-ecdsa-sha2-nistp256 => ECDSA-P256[QV]
pgp-sign-rsa => RSA[QV]
pgp-sign-dss => (none)
ssh-falcon512 => FN-DSA-512[QR L1]
ssh-ecdsa-nistp256-falcon512 => FN-DSA-512[QR L1]
ssh-rsa3072-falcon512 => FN-DSA-512[QR L1]
ssh-ecdsa-nistp256-mldsa-44 => ML-DSA-65[QR L3]
ssh-ecdsa-nistp384-mldsa-65 => ML-DSA-65[QR L3]
ssh-ecdsa-nistp521-mldsa-87 => ML-DSA-65[QR L3]
ssh-rsa3072-mldsa-44 => ML-DSA-44[QR L2]
ssh-sphincssha2128fsimple => SLH-DSA-SHA2-128f[QR L1]
ssh-ecdsa-nistp521-sphincssha2256fsimple => SLH-DSA-SHA2-256f[QR L5]
3des-cbc => 3DES[BROKEN]
des-cbc => DES[BROKEN]
aes128-cbc => AES-128-CBC[RM L1]
aes192-ctr => AES-192-CTR[QR L3]
aes256-ctr => AES-256-CTR[QR L5]
rijndael-cbc@lysator.liu.se => (none)
arcfour => RC4[BROKEN]
arcfour128 => RC4[BROKEN]
arcfour256 => RC4[BROKEN]
blowfish-cbc => Blowfish[BROKEN]
cast128-cbc => (none)
idea-cbc => (none)
twofish256-ctr => (none)
serpent256-ctr => (none)
AEAD_AES_256_GCM => AES-256-GCM[QR L5]
chacha20-poly1305@openssh.com => ChaCha20-Poly1305[QR L5]
hmac-md5-96 => HMAC-MD5[BROKEN]
hmac-sha1-96-etm@openssh.com => HMAC-SHA-1[RM]
hmac-sha2-512 => HMAC-SHA-512[QR L5]
hmac-sha2-512-etm@openssh.com => HMAC-SHA-512[QR L5]
hmac-ripemd160@openssh.com => HMAC[?]
hmac-sha3-256 => HMAC-SHA3-256[QR L2]
umac-64-etm@openssh.com => UMAC-64[RM]
umac-128@openssh.com => UMAC-128[QR]
## G. JCA / BouncyCastle
SHA256withRSA => RSA[QV]
SHA1withRSA => RSA[QV], SHA-1[BROKEN]
SHAwithRSA => RSA[QV]
SHAwithDSA => DSA[BROKEN]
SHA1withDSA => DSA[BROKEN], SHA-1[BROKEN]
MD2withRSA => RSA[QV]
MD4withRSA => RSA[QV]
MD5withRSA => RSA[QV], MD5[BROKEN]
MD5andSHA1withRSA => RSA[QV], SHA-1[BROKEN]
NONEwithRSA => RSA[QV]
NONEwithECDSA => ECDSA[QV]
NONEwithDSA => DSA[BROKEN]
SHA256withRSA/PSS => RSA[QV]
SHA1withRSAandMGF1 => RSA[QV], SHA-1[BROKEN]
SHA256withRSAandMGF1 => RSA[QV]
SHA512/256withRSA => RSA[QV]
SHA3-256withRSA => RSA[QV]
SHA3-256withECDSA => ECDSA[QV]
RIPEMD160withRSA => RSA[QV]
SHA256withECDSAinP1363Format => ECDSA[QV]
SHA1withPLAIN-ECDSA => ECDSA[QV]
SHA256withPLAIN-ECDSA => ECDSA[QV]
SHA1withCVC-ECDSA => ECDSA[QV]
SHA256withECNR => SHA-256[QR L2]
SHA1withECNR => SHA-1[BROKEN]
SHA256withSM2 => SHA-256[QR L2]
SM3withSM2 => (none)
SHA256withECGDSA => SHA-256[QR L2]
SHA256withDDSA => SHA-256[QR L2]
SHA256withDETDSA => SHA-256[QR L2]
SHA256withDetECDSA => ECDSA[QV]
GOST3411withECGOST3410 => (none)
GOST3411withGOST3410 => (none)
SHA256withXMSS => SHA-256[QR L2]
SHA512withSPHINCS256 => SLH-DSA[QR]
SHA256withLMS => SHA-256[QR L2]
SHA512withRainbow => SHA-512[QR L5]
SHAKE256withEd448 => Ed448[QV]
EC => (none)
XDH => (none)
DH => FFDH[QV]
DiffieHellman => FFDH[QV]
ECDHC => ECDH[QV]
ECMQV => (none)
ECMQVwithSHA256KDF => SHA-256[QR L2]
ECMQVwithSHA512CKDF => SHA-512[QR L5]
MQV => (none)
MQVwithSHA256KDF => SHA-256[QR L2]
DHwithSHA256KDF => SHA-256[QR L2]
DHUwithSHA256KDF => SHA-256[QR L2]
DHwithRFC2631KDF => (none)
ECDHwithSHA256KDF => ECDH[QV]
ECCDHwithSHA256KDF => SHA-256[QR L2]
ECCDHwithSHA512CKDF => SHA-512[QR L5]
ECCDHUwithSHA384KDF => SHA-384[QR L4]
ECKAEGwithSHA256KDF => SHA-256[QR L2]
X25519withSHA256KDF => X25519[QV]
XDHwithSHA256KDF => SHA-256[QR L2]
ECIES => (none)
ECIESwithSHA256 => SHA-256[QR L2]
ECIESwithAES-CBC => AES-CBC[?]
ECIESwithSHA256andAES-CBC => AES-CBC[?]
ECIESwithSHA1andDESede-CBC => 3DES[BROKEN]
IES => (none)
DHIES => (none)
DHIESwithAES-CBC => AES-CBC[?]
ElGamal => (none)
ElGamal/None/PKCS1Padding => (none)
SM2 => (none)
SM4 => (none)
SM3 => (none)
RSA/ECB/PKCS1Padding => RSA[QV]
RSA/NONE/NoPadding => RSA[QV]
RSA/ECB/OAEPWithSHA-1AndMGF1Padding => RSA[QV], SHA-1[BROKEN]
RSA/ECB/OAEPWithMD5AndMGF1Padding => RSA[QV], MD5[BROKEN]
RSA/ECB/OAEPWithSHA-256AndMGF1Padding => RSA[QV]
RSASSA-PSS => RSA[QV]
RSASSA-PSS-params => RSA[QV]
AES => AES[?]
AES_128/ECB/NoPadding => AES-128-ECB[BROKEN]
AES_256/GCM/NoPadding => AES-256-GCM[QR L5]
AES/CTR/NoPadding => AES-CTR[?]
AES/ECB/PKCS7Padding => AES-ECB[BROKEN]
AESWrap => AES[?]
AESWrap_256 => AES[?]
AES/KWP/NoPadding => AES-KW[?]
AES-GCM-SIV => AES-GCM-SIV[?]
DES => DES[BROKEN]
DES/ECB/NoPadding => DES[BROKEN]
DESede => 3DES[BROKEN]
DESede/ECB/PKCS5Padding => 3DES[BROKEN]
DESedeWrap => 3DES[BROKEN]
TripleDES => 3DES[BROKEN]
TDEA => (none)
Blowfish/ECB/PKCS5Padding => Blowfish[BROKEN]
RC2 => (none)
RC2/CBC/PKCS5Padding => (none)
RC5 => (none)
IDEA => (none)
CAST5 => (none)
Skipjack => (none)
Twofish => (none)
Serpent => (none)
SEED => (none)
Camellia => (none)
ARCFOUR => RC4[BROKEN]
ChaCha20-Poly1305 => ChaCha20-Poly1305[QR L5]
XSalsa20 => (none)
GOST28147 => (none)
PBEWithMD5AndDES => MD5[BROKEN]
PBEWithMD5AndTripleDES => 3DES[BROKEN]
PBEWithMD2AndDES => (none)
PBEWithSHA1AndDESede => 3DES[BROKEN]
PBEWithSHA1AndRC2_40 => SHA-1[BROKEN]
PBEWithSHA1AndRC4_128 => RC4[BROKEN]
PBEWithSHA256And256BitAES-CBC-BC => AES-CBC[?]
PBEWithHmacSHA256AndAES_128 => AES-128[RM L1]
PBEWithHmacSHA512/256AndAES_256 => AES-256[QR L5]
PBKDF2WithHmacSHA1 => SHA-1[BROKEN]
PBKDF2WithHmacSHA256 => SHA-256[QR L2]
PBKDF2WithHmacSHA512 => SHA-512[QR L5]
SCRYPT => SCRYPT[QR]
HKDF-SHA256 => SHA-256[QR L2]
SHA => (none)
SHA1 => SHA-1[BROKEN]
SHA-1 => SHA-1[BROKEN]
SHA1PRNG => SHA-1[BROKEN]
MD2 => (none)
MD4 => MD4[BROKEN]
MD5 => MD5[BROKEN]
SHA-512/256 => SHA-512[QR L5]
SHA-512/224 => SHA-512[QR L5]
SHA512_224 => SHA-512[QR L5]
RIPEMD160 => (none)
WHIRLPOOL => (none)
Tiger => (none)
KECCAK-256 => (none)
HmacSHA1 => HMAC-SHA-1[RM]
HmacMD5 => HMAC-MD5[BROKEN]
HmacSHA512/224 => HMAC-SHA-512[QR L5]
HmacSHA3-256 => HMAC-SHA3-256[QR L2]
HmacRIPEMD160 => HMAC[?]
AESCMAC => AES[?]
Poly1305 => (none)
KMAC256 => (none)
GMAC => (none)
ML-KEM => ML-KEM-768[QR L3]
ML-KEM-512 => ML-KEM-512[QR L1]
ML-DSA => ML-DSA-65[QR L3]
ML-DSA-65 => ML-DSA-65[QR L3]
ML-DSA-65-WITH-SHA512 => ML-DSA-65[QR L3]
MLDSA44-RSA2048-PSS-SHA256 => ML-DSA-44[QR L2]
MLDSA44-Ed25519-SHA512 => ML-DSA-44[QR L2]
MLDSA65-ECDSA-P256-SHA512 => ML-DSA-65[QR L3]
MLDSA87-ECDSA-P384-SHA512 => ML-DSA-87[QR L5]
MLDSA87-ED448-SHAKE256 => ML-DSA-87[QR L5]
MLKEM768-RSA2048-SHA3-256 => ML-KEM-768[QR L3]
MLKEM768-RSA3072-HMAC-SHA512 => ML-KEM-512[QR L1]
MLKEM768-ECDH-P384-HMAC-SHA512 => Hybrid-EC-MLKEM512[HYB L1]
MLKEM768-X25519-SHA3-256 => X25519MLKEM768[HYB L3]
MLKEM1024-ECDH-P521 => ML-KEM-1024[QR L5]
SLH-DSA-SHA2-128S => SLH-DSA-SHA2-128s[QR L1]
SLH-DSA-SHAKE-256F-WITH-SHAKE256 => SLH-DSA-SHAKE-256f[QR L5]
SLH-DSA-SHA2-192F-WITH-SHA512 => SLH-DSA-SHA2-192f[QR L3]
SPHINCS+-SHAKE256-128f-robust => SLH-DSA-SHAKE-128f[QR L1]
SPHINCSPLUS => SLH-DSA[QR]
FALCON-1024 => FN-DSA-1024[QR L5]
NTRU => (none)
SIKE => (none)
sikep434 => (none)
SIDHp751 => (none)
Rainbow-III-Classic => (none)
Picnic => (none)
GeMSS => (none)
CMCE => (none)
mceliece348864 => (none)
BIKE => (none)
HQC => (none)
XMSS => (none)
XMSS-SHA2_10_256 => (none)
XMSSMT => (none)
LMS => (none)
LMS_SHA256_M32_H10 => SHA-256[QR L2]
HSS => (none)
SNTRUPRIME => (none)
SABER => (none)
XWING => (none)
X-Wing => (none)
## H. Go / .NET / Windows / Apple / Python
DSAWithSHA256 => SHA-256[QR L2]
DSAWithSHA1 => SHA-1[BROKEN]
ECDSAWithSHA256 => ECDSA[QV]
SHA256WithRSAPSS => RSA[QV]
PureEd25519 => Ed25519[QV]
MD5WithRSA => RSA[QV], MD5[BROKEN]
sha256RSA => SHA-256[QR L2]
sha1RSA => SHA-1[BROKEN]
md5RSA => MD5[BROKEN]
sha384RSA => SHA-384[QR L4]
sha512RSA => SHA-512[QR L5]
sha256ECDSA => ECDSA[QV]
sha1ECDSA => ECDSA[QV]
sha256DSA => SHA-256[QR L2]
sha1DSA => SHA-1[BROKEN]
RSACng => RSA[QV]
DSACng => (none)
DSACryptoServiceProvider => (none)
ECDsaCng => ECDSA[QV]
ECDiffieHellman => (none)
ECDiffieHellmanCng => (none)
ECDH_P256 => ECDH-P256[QV]
ECDSA_P384 => ECDSA-P384[QV]
ECDiffieHellmanP256 => ECDH-P256[QV]
RijndaelManaged => (none)
Aes256 => AES-256[QR L5]
AesGcm => AES-GCM[?]
AesCng => AES[?]
TripleDESCng => 3DES[BROKEN]
RC2CryptoServiceProvider => (none)
MD5CryptoServiceProvider => MD5[BROKEN]
SHA1Managed => SHA-1[BROKEN]
HMACSHA1 => HMAC-SHA-1[RM]
HMACSHA256 => HMAC-SHA-256[QR L2]
BCRYPT_RSA_ALGORITHM => RSA[QV]
BCRYPT_ECDH_P256_ALGORITHM => ECDH-P256[QV]
BCRYPT_ECDSA_P256_ALGORITHM => ECDSA-P256[QV]
BCRYPT_DH_ALGORITHM => (none)
BCRYPT_DSA_ALGORITHM => (none)
BCRYPT_MLKEM_ALGORITHM => ML-KEM-768[QR L3]
BCRYPT_MLDSA_ALGORITHM => ML-DSA-65[QR L3]
BCRYPT_DES_ALGORITHM => (none)
BCRYPT_RC2_ALGORITHM => (none)
CALG_RSA_KEYX => RSA[QV]
CALG_DSS_SIGN => (none)
CALG_DH_EPHEM => (none)
kSecAttrKeyTypeRSA => (none)
kSecAttrKeyTypeECSECPrimeRandom => (none)
eciesEncryptionCofactorX963SHA256AESGCM => AES-GCM[?]
rsaSignatureMessagePKCS1v15SHA256 => RSA[QV]
ecdsaSignatureMessageX962SHA256 => ECDSA[QV]
ecdhKeyExchangeCofactorX963SHA256 => ECDH[QV]
RSASSA-PKCS1-v1_5 => RSA[QV]
rsa-sha256 => RSA[QV]
RSA-SHA1 => RSA[QV], SHA-1[BROKEN]
RSA-MD5 => RSA[QV], MD5[BROKEN]
RSA-SHA1-2 => RSA[QV]
RSA-RIPEMD160 => RSA[QV]
RSA-SHA3-256 => RSA[QV]
sha256WithRSAEncryption => RSA[QV]
sha1WithRSAEncryption => RSA[QV], SHA-1[BROKEN]
md5WithRSAEncryption => RSA[QV], MD5[BROKEN]
id-rsassa-pkcs1-v1_5-with-sha3-256 => RSA[QV]
DSA-SHA1 => DSA[BROKEN]
DSA-SHA256 => DSA[BROKEN]
dsa_with_SHA1 => DSA[BROKEN]
dsa_with_SHA256 => DSA[BROKEN]
id-dsa-with-sha256 => SHA-256[QR L2]
id-dsa-with-sha1 => SHA-1[BROKEN]
dsaWithSHA1 => SHA-1[BROKEN]
dsaWithSHA => (none)
dsaEncryption => (none)
id-dsa => (none)
id-ecPublicKey => (none)
ecdsa-with-SHA1 => ECDSA[QV]
ecdsa-with-SHA256 => ECDSA[QV]
dhKeyAgreement => (none)
X9.42 DH => (none)
des-ede-cbc => DES[BROKEN]
des-ede3-cbc => 3DES[BROKEN]
DES-EDE => DES[BROKEN]
DESX-CBC => (none)
des-cfb => DES[BROKEN]
bf-cbc => Blowfish[BROKEN]
cast5-cbc => (none)
rc2-40-cbc => (none)
rc4-40 => RC4[BROKEN]
rc4-hmac-md5 => RC4[BROKEN], MD5[BROKEN]
seed-cbc => (none)
aes-256-cbc-hmac-sha256 => AES-256-CBC[QR L5]
aes-256-cbc-hmac-sha1 => AES-256-CBC[QR L5]
id-aes256-GCM => AES-256-GCM[QR L5]
id-aes256-wrap => AES-256[QR L5]
aes-256-xts => AES-256-XTS[QR L5]
aes-256-siv => AES-256-SIV[QR L5]
aes-128-ecb => AES-128-ECB[BROKEN]
aes256 => AES-256[QR L5]
sha512-256 => SHA-512[QR L5]
sha512-224 => SHA-512[QR L5]
md5-sha1 => SHA-1[BROKEN]
sha3-256 => SHA3-256[QR L2]
shake256 => SHAKE256[QR L5]
blake2b512 => BLAKE2[QR]
blake2s256 => BLAKE2[QR]
sm3 => (none)
ripemd160 => (none)
whirlpool => (none)
hmacWithSHA256 => HMAC-SHA-256[QR L2]
hmacWithSHA1 => HMAC-SHA-1[RM]
SHA2 => (none)
sha-2 => (none)
AES-CBC => AES-CBC[?]
AES-KW => AES-KW[?]
ECDSA => ECDSA[QV]
HMAC => HMAC[?]
PBKDF2 => PBKDF2[QR]
Fernet => (none)
bcrypt => (none)
crypt => (none)
md5crypt => MD5[BROKEN]
sha512crypt => SHA-512[QR L5]
sha256crypt => SHA-256[QR L2]
aes128-cts-hmac-sha1-96 => AES-128[RM L1]
aes256-cts-hmac-sha384-192 => AES-256[QR L5]
des-cbc-md5 => MD5[BROKEN]
des3-cbc-sha1 => 3DES[BROKEN]
aes-xts-plain64 => AES-XTS[?]
aes-cbc-essiv:sha256 => AES-CBC[?]
## I. XML-DSig / XML-Enc URIs
http://www.w3.org/2000/09/xmldsig#rsa-sha1 => SHA-1[BROKEN]
http://www.w3.org/2001/04/xmldsig-more#rsa-sha256 => SHA-256[QR L2]
http://www.w3.org/2001/04/xmldsig-more#rsa-sha512 => SHA-512[QR L5]
http://www.w3.org/2001/04/xmldsig-more#rsa-md5 => MD5[BROKEN]
http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1 => RSA[QV]
http://www.w3.org/2000/09/xmldsig#dsa-sha1 => SHA-1[BROKEN]
http://www.w3.org/2009/xmldsig11#dsa-sha256 => SHA-256[QR L2]
http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256 => ECDSA[QV]
http://www.w3.org/2000/09/xmldsig#hmac-sha1 => SHA-1[BROKEN]
http://www.w3.org/2001/04/xmldsig-more#hmac-sha256 => SHA-256[QR L2]
http://www.w3.org/2001/04/xmlenc#rsa-1_5 => (none)
http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p => (none)
http://www.w3.org/2009/xmlenc11#rsa-oaep => (none)
http://www.w3.org/2009/xmlenc11#ECDH-ES => ECDH[QV]
http://www.w3.org/2001/04/xmlenc#dh => (none)
http://www.w3.org/2001/04/xmlenc#tripledes-cbc => 3DES[BROKEN]
http://www.w3.org/2001/04/xmlenc#aes256-cbc => AES-256-CBC[QR L5]
http://www.w3.org/2001/04/xmlenc#sha256 => SHA-256[QR L2]
## J. JOSE / COSE / HPKE / Noise
HS256 => HMAC-SHA-256[QR L2]
HS512 => HMAC-SHA-512[QR L5]
RS1 => (none)
RS256 => RSA[QV]
RS512 => RSA[QV]
PS256 => RSA[QV]
ES256 => ECDSA-P256[QV]
ES256K => ECDSA-secp256k1[QV]
ES384 => ECDSA-P384[QV]
ES512 => ECDSA-P521[QV]
ESP256 => ECDH-P256[QV]
ESP384 => ECDH-P384[QV]
ESP512 => (none)
ESB256 => (none)
ESB384 => (none)
EdDSA => Ed25519[QV]
Ed25519 => Ed25519[QV]
Ed448 => Ed448[QV]
RSA1_5 => RSA[QV]
RSA-OAEP => RSA[QV]
RSA-OAEP-256 => RSA[QV]
RSA-OAEP-512 => RSA[QV]
ECDH-ES => ECDH[QV]
ECDH-ES+A128KW => ECDH[QV]
ECDH-ES+HKDF-256 => ECDH[QV]
ECDH-SS + HKDF-512 => ECDH[QV]
ECDH-1PU => ECDH[QV]
A128KW => (none)
A256GCM => (none)
A128CBC-HS256 => (none)
PBES2-HS256+A128KW => (none)
dir => (none)
none => (none)
ML-DSA-44-ES256 => ML-DSA-44[QR L2]
ML-DSA-65-ES256 => ML-DSA-65[QR L3]
ML-DSA-44-Ed25519 => ML-DSA-44[QR L2]
SLH-DSA-SHA2-128s => SLH-DSA-SHA2-128s[QR L1]
FN-DSA-512 => FN-DSA-512[QR L1]
HSS-LMS => (none)
WalnutDSA => (none)
RSAES-OAEP w/ SHA-256 => RSA[QV]
RSAES-OAEP w/ SHA-512 => RSA[QV]
RSASSA-PKCS1-v1_5 w/ SHA-1 => RSA[QV], SHA-1[BROKEN]
SHA-256/64 => SHA-256[QR L2]
SHA-512/256 COSE => SHA-512[QR L5]
direct+HKDF-SHA-256 => SHA-256[QR L2]
HPKE-0 => (none)
HPKE-Base-P256-SHA256-A128GCM => ECDH-P256[QV]
DHKEM(P-256, HKDF-SHA256) => ECDH-P256[QV]
DHKEM(X25519, HKDF-SHA256) => X25519[QV]
DHKEM(X448, HKDF-SHA512) => X448[QV]
DHKEM(CP-256, HKDF-SHA256) => ECDH-P256[QV]
MLKEM768-P256 => SecP256r1MLKEM768[HYB L3]
MLKEM768-X25519 => X25519MLKEM768[HYB L3]
MLKEM1024-P384 => SecP384r1MLKEM1024[HYB L5]
DH_KEM_X25519_HKDF_SHA256 => X25519[QV]
Noise_XX_25519_ChaChaPoly_BLAKE2s => BLAKE2[QR]
Noise_XX_25519_ChaChaPoly_SHA256 => SHA-256[QR L2]
Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s => BLAKE2[QR]
Noise_XX_25519_AESGCM_SHA256 => AES[?]
Noise_NK_448_ChaChaPoly_SHA512 => SHA-512[QR L5]
curve25519xsalsa20poly1305 => X25519[QV]
xsalsa20poly1305 => (none)
XChaCha20-Poly1305 => ChaCha20-Poly1305[QR L5]
BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_ => SHA-256[QR L2]
BLS12381G1_XMD:SHA-256_SSWU_RO_ => SHA-256[QR L2]
P256_XMD:SHA-256_SSWU_RO_ => ECDH-P256[QV]
edwards25519_XMD:SHA-512_ELL2_RO_ => SHA-512[QR L5]
OPAQUE-3DH => (none)
SRP-6a-SHA256 => SHA-256[QR L2]
SRP_NG_2048_SHA256 => SHA-256[QR L2]
SPAKE2-P256-SHA256-HKDF-SHA256-HMAC-SHA256 => ECDH-P256[QV]
SPAKE2-Ed25519-SHA256-HKDF-HMAC => Ed25519[QV]
SECDSA-SHA256 => ECDSA[QV]
Schnorr-SHA256 => SHA-256[QR L2]
BIP340 => (none)
SCRAM-SHA-256 => SHA-256[QR L2]
SCRAM-SHA-1 => SHA-1[BROKEN]
## K. PKCS#11
CKM_RSA_PKCS => RSA[QV]
CKM_RSA_PKCS_OAEP => RSA[QV]
CKM_RSA_PKCS_PSS => RSA[QV]
CKM_RSA_X_509 => RSA[QV]
CKM_SHA1_RSA_PKCS => RSA[QV]
CKM_MD5_RSA_PKCS => RSA[QV]
CKM_SHA256_RSA_PKCS => RSA[QV]
CKM_SHA256_RSA_PKCS_PSS => RSA[QV]
CKM_DSA => (none)
CKM_DSA_SHA1 => SHA-1[BROKEN]
CKM_DSA_SHA256 => SHA-256[QR L2]
CKM_DSA_SHA512 => SHA-512[QR L5]
CKM_DSA_KEY_PAIR_GEN => (none)
CKM_DH_PKCS_DERIVE => (none)
CKM_DH_PKCS_KEY_PAIR_GEN => (none)
CKM_X9_42_DH_DERIVE => (none)
CKM_ECDSA => ECDSA[QV]
CKM_ECDSA_SHA256 => ECDSA[QV]
CKM_ECDSA_SHA1 => ECDSA[QV]
CKM_EC_KEY_PAIR_GEN => (none)
CKM_EDDSA => (none)
CKM_ECDH1_DERIVE => ECDH[QV]
CKM_ECMQV_DERIVE => (none)
CKM_XEDDSA => (none)
CKM_ML_KEM => ML-KEM-768[QR L3]
CKM_ML_DSA => ML-DSA-65[QR L3]
CKM_HASH_ML_DSA_SHA256 => ML-DSA-65[QR L3]
CKM_HASH_ML_DSA_SHA512 => ML-DSA-65[QR L3]
CKM_SLH_DSA => SLH-DSA[QR]
CKM_HASH_SLH_DSA_SHA256 => SLH-DSA-SHA2-256s[QR L5]
CKM_HSS => (none)
CKM_XMSS => (none)
CKM_AES_GCM => AES-GCM[?]
CKM_AES_ECB => AES-ECB[BROKEN]
CKM_AES_CBC_PAD => AES-CBC[?]
CKM_AES_KEY_WRAP_KWP => AES-KW[?]
CKM_DES_CBC => (none)
CKM_DES_ECB => (none)
CKM_DES3_CBC => 3DES[BROKEN]
CKM_DES2_KEY_GEN => (none)
CKM_RC2_CBC => (none)
CKM_RC4 => RC4[BROKEN]
CKM_SHA_1 => SHA-1[BROKEN]
CKM_SHA_1_HMAC => SHA-1[BROKEN]
CKM_SHA256_HMAC => SHA-256[QR L2]
CKM_SHA512_256 => SHA-512[QR L5]
CKM_SHA512_224 => SHA-512[QR L5]
CKM_GOSTR3410_WITH_GOSTR3411 => (none)
CKM_KEA_KEY_DERIVE => (none)
CKK_RSA => RSA[QV]
CKK_DSA => (none)
CKK_DH => (none)
CKK_EC => (none)
CKK_EC_EDWARDS => (none)
CKK_ML_DSA => ML-DSA-65[QR L3]
## L. Cloud KMS / PKI names (through identify_all)
RSA_2048 => RSA-2048[QV]
RSA_4096 => RSA-4096[QV]
ECC_NIST_P256 => ECDH-P256[QV]
ECC_NIST_P521 => ECDH-P521[QV]
ECC_SECG_P256K1 => ECDH-P256[QV]
ECC_NIST_EDWARDS25519 => (none)
SM2PKE => (none)
SYMMETRIC_DEFAULT => (none)
HMAC_256 => HMAC[?]
HMAC_512 => HMAC[?]
ML_DSA_44 => ML-DSA-44[QR L2]
RSAES_OAEP_SHA_1 => RSA[QV], SHA-1[BROKEN]
RSAES_OAEP_SHA_256 => RSA[QV]
RSASSA_PSS_SHA_512 => RSA[QV]
RSASSA_PKCS1_V1_5_SHA_256 => RSA[QV]
ECDSA_SHA_256 => ECDSA[QV]
ECDSA_SHA_512 => ECDSA[QV]
SM2DSA => (none)
ED25519_SHA_512 => Ed25519[QV]
ML_DSA_SHAKE_256 => ML-DSA-65[QR L3]
RSA_SIGN_PSS_2048_SHA256 => RSA[QV]
RSA_SIGN_PKCS1_4096_SHA512 => RSA[QV]
RSA_SIGN_RAW_PKCS1_2048 => RSA[QV]
RSA_DECRYPT_OAEP_3072_SHA256 => RSA[QV]
RSA_DECRYPT_OAEP_2048_SHA1 => RSA[QV], SHA-1[BROKEN]
EC_SIGN_P256_SHA256 => ECDH-P256[QV]
EC_SIGN_P384_SHA384 => ECDH-P384[QV]
EC_SIGN_SECP256K1_SHA256 => ECDH-secp256k1[QV]
EC_SIGN_ED25519 => Ed25519[QV]
KEM_ECDH_P256 => ECDH-P256[QV]
KEM_XWING => (none)
PQ_SIGN_ML_DSA_65 => ML-DSA-65[QR L3]
PQ_SIGN_SLH_DSA_SHA2_128S => SLH-DSA-SHA2-128s[QR L1]
GOOGLE_SYMMETRIC_ENCRYPTION => (none)
SHA256WITHRSA => RSA[QV]
SHA256WITHECDSA => ECDSA[QV]
SHA256_RSA => RSA[QV]
SHA256WITHSM2 => SHA-256[QR L2]
RSA-HSM => RSA[QV]
EC-HSM => (none)
RSA_1024 => RSA-1024[BROKEN]
RSA 2048 bits => RSA-2048[QV]
RSA (2048) => RSA[QV]
RSA2048-SHA256 => RSA-2048[QV]
EC_prime256v1 => ECDH-P256[QV]
EC_secp384r1 => ECDH-P384[QV]
RSAE-2048 => RSA[QV]
RSA_PKCS1_2048_8192_SHA256 => RSA[QV]
RSA_PSS_2048_8192_SHA512 => RSA[QV]
ECDSA_P256_SHA256_ASN1 => ECDSA-P256[QV]
RS256-4096 => (none)
Elliptic Curve P-256 => ECDH-P256[QV]
rsa_bits=1024 => RSA[QV]
1024-bit RSA => (none)
2048 RSA => (none)
SHA256 RSA => SHA-256[QR L2]
SHA-256 with RSA => SHA-256[QR L2]
SHA-256 with DSA => SHA-256[QR L2]
SHA-256 with RSA Encryption => SHA-256[QR L2]
SHA-1 with RSA => SHA-1[BROKEN]
MD5 with RSA Encryption => MD5[BROKEN]
ECDSA with SHA-256 => ECDSA[QV]
DSA with SHA-256 => SHA-256[QR L2]
DSA-2048 => DSA[BROKEN]
DSA-2048-SHA-256 => DSA[BROKEN]
RSASSA-PKCS1-2048-SHA-256 => RSA[QV]
## M. liboqs / oqs-provider signatures, KEMs
Kyber512 => ML-KEM-512[QR L1]
Kyber768 => ML-KEM-768[QR L3]
Kyber1024 => ML-KEM-1024[QR L5]
Kyber768-90s => ML-KEM-768[QR L3]
Dilithium2 => ML-DSA-44[QR L2]
Dilithium3 => ML-DSA-65[QR L3]
Dilithium4 => ML-DSA-65[QR L3]
Dilithium5 => ML-DSA-87[QR L5]
Dilithium2-AES => ML-DSA-44[QR L2]
dilithium2_aes => ML-DSA-44[QR L2]
Dilithium5-R3 => ML-DSA-87[QR L5]
mldsa44 => ML-DSA-44[QR L2]
p256_mldsa44 => ML-DSA-44[QR L2]
rsa3072_mldsa44 => ML-DSA-44[QR L2]
p384_mldsa65 => ML-DSA-65[QR L3]
p521_mldsa87 => ML-DSA-87[QR L5]
mldsa44_pss2048 => ML-DSA-44[QR L2]
mldsa44_rsa2048 => ML-DSA-44[QR L2]
mldsa44_ed25519 => ML-DSA-44[QR L2]
mldsa65_p256 => ML-DSA-65[QR L3]
mldsa87_ed448 => ML-DSA-87[QR L5]
rsa3072_dilithium2 => ML-DSA-44[QR L2]
p256_dilithium2 => ML-DSA-44[QR L2]
ecdsa-p256-mldsa44 => ML-DSA-65[QR L3]
falcon512 => FN-DSA-512[QR L1]
falconpadded1024 => FN-DSA-1024[QR L5]
p256_falcon512 => FN-DSA-512[QR L1]
rsa3072_falcon512 => FN-DSA-512[QR L1]
p521_falcon1024 => FN-DSA-1024[QR L5]
p521_falconpadded1024 => FN-DSA-1024[QR L5]
sphincssha2128fsimple => SLH-DSA-SHA2-128f[QR L1]
sphincssha2192fsimple => SLH-DSA-SHA2-192f[QR L3]
sphincsshake128fsimple => SLH-DSA-SHAKE-128f[QR L1]
sphincsshake256fsimple => SLH-DSA-SHAKE-256f[QR L5]
rsa3072_sphincssha2128fsimple => SLH-DSA-SHA2-128f[QR L1]
p256_sphincssha2128ssimple => SLH-DSA-SHA2-128s[QR L1]
sphincsharaka128frobust => SLH-DSA[QR]
SPHINCS+-Haraka-128f-simple => SLH-DSA[QR]
SPHINCS+-SHA2-256s-simple => SLH-DSA-SHA2-256s[QR L5]
SPHINCS+-SHA256-192s-robust => SLH-DSA-SHA2-192s[QR L3]
SLH_DSA_PURE_SHA2_128S => SLH-DSA-SHA2-128s[QR L1]
SLH_DSA_SHAKE_192F => SLH-DSA-SHAKE-192f[QR L3]
HashSLH-DSA-SHA2-128s-with-SHA256 => SLH-DSA-SHA2-128s[QR L1]
HashML-DSA-65-SHA512 => ML-DSA-65[QR L3]
SHA512-ML-DSA-44 => ML-DSA-44[QR L2]
MAYO-1 => (none)
mayo2 => (none)
p256_mayo1 => ECDH-P256[QV]
CROSS-rsdp-128-balanced => (none)
CROSSrsdp128balanced => (none)
UOV-Is => (none)
OV-Ip-pkc => (none)
snova2454 => (none)
p256_snova2454 => ECDH-P256[QV]
BIKE-L1 => (none)
HQC-128 => (none)
Classic-McEliece-6688128f => (none)
FrodoKEM-640-AES => AES[?]
FrodoKEM-976-SHAKE => (none)
NTRU-HPS-2048-509 => (none)
sntrup761 => (none)
LightSaber-KEM => (none)
SIKE-p751 => (none)
FNDSA512 => (none)
ML-DSA-87-ipd => ML-DSA-87[QR L5]
ML-KEM-768-ipd => ML-KEM-768[QR L3]
## N. OIDs
1.2.840.113549.1.1.1 => RSA[QV]
1.2.840.113549.1.1.2 => (none)
1.2.840.113549.1.1.3 => (none)
1.2.840.113549.1.1.4 => RSA[QV], MD5[BROKEN]
1.2.840.113549.1.1.5 => RSA[QV], SHA-1[BROKEN]
1.2.840.113549.1.1.7 => (none)
1.2.840.113549.1.1.10 => RSA[QV]
1.2.840.113549.1.1.11 => RSA[QV]
1.2.840.113549.1.1.14 => RSA[QV]
1.2.840.113549.1.1.15 => (none)
1.2.840.113549.1.1.16 => (none)
1.3.14.3.2.15 => (none)
1.3.14.3.2.29 => (none)
1.3.14.3.2.27 => (none)
1.3.14.3.2.13 => (none)
1.3.14.3.2.12 => (none)
1.3.14.3.2.3 => (none)
2.5.8.1.1 => (none)
1.3.36.3.3.1.2 => (none)
1.2.840.113549.1.3.1 => (none)
1.2.840.10046.2.1 => (none)
1.2.840.10040.4.1 => DSA[BROKEN]
1.2.840.10040.4.3 => DSA[BROKEN], SHA-1[BROKEN]
2.16.840.1.101.3.4.3.1 => DSA[BROKEN]
2.16.840.1.101.3.4.3.2 => DSA[BROKEN]
2.16.840.1.101.3.4.3.3 => (none)
2.16.840.1.101.3.4.3.4 => (none)
2.16.840.1.101.3.4.3.6 => (none)
2.16.840.1.101.3.4.3.10 => (none)
2.16.840.1.101.3.4.3.14 => (none)
1.2.840.10045.2.1 => (none)
1.2.840.10045.4.1 => ECDSA[QV], SHA-1[BROKEN]
1.2.840.10045.4.2 => (none)
1.2.840.10045.4.3 => (none)
1.2.840.10045.4.3.1 => ECDSA[QV]
1.2.840.10045.4.3.2 => ECDSA[QV]
1.2.840.10045.3.1.7 => (none)
1.3.132.0.34 => (none)
1.3.132.1.12 => (none)
1.3.132.1.13 => (none)
1.3.101.110 => X25519[QV]
1.3.101.112 => Ed25519[QV]
1.3.101.115 => (none)
1.2.156.10197.1.501 => (none)
1.2.643.7.1.1.1.1 => (none)
2.16.840.1.101.3.4.3.17 => ML-DSA-44[QR L2]
2.16.840.1.101.3.4.3.19 => ML-DSA-87[QR L5]
2.16.840.1.101.3.4.3.20 => SLH-DSA-SHA2-128s[QR L1]
2.16.840.1.101.3.4.3.31 => SLH-DSA-SHAKE-256f[QR L5]
2.16.840.1.101.3.4.3.32 => (none)
2.16.840.1.101.3.4.3.34 => (none)
2.16.840.1.101.3.4.3.35 => (none)
2.16.840.1.101.3.4.4.2 => ML-KEM-768[QR L3]
1.3.6.1.5.5.7.6.37 => (none)
1.3.6.1.5.5.7.6.45 => (none)
1.3.6.1.4.1.62253.25722 => (none)
1.2.840.113549.1.9.16.3.17 => (none)
1.3.6.1.5.5.7.6.34 => (none)
1.3.9999.3.6 => (none)
1.3.6.1.4.1.2.267.12.4.4 => (none)
1.3.6.1.4.1.22554.5.6.1 => (none)
```
