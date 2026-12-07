# Review of the mathematical foundations in the vision document

The AegisQ vision document contains proofs and claims that set up the threat model. Most of them are correct in outline. This note records the places where they need correcting or qualifying before they appear in anything public. It is a review by an engineer, not a substitute for review by a cryptographer.

## Corrections

### 1. ML-KEM decryption-failure probabilities

FIPS 203 gives these decryption-failure probabilities:

| Parameter set | δ |
|---|---|
| ML-KEM-512 | 2^-138.8 |
| ML-KEM-768 | 2^-164.8 |
| ML-KEM-1024 | 2^-174.8 |

**Correction:** the figure 2^-138.8 is ML-KEM-512's. Do not quote it for ML-KEM-768. The correctness proof sketch is otherwise sound. The error term `e^T r + e2 − s^T e1 + ...` has to stay below `q/4` in every coefficient, and δ bounds the probability that it does not.

### 2. X25519 in the hybrid combiner theorem

The vision says the combiner is IND-CCA2 if *either* component KEM is IND-CCA2, and lists X25519 as one of those components.

**Correction:** X25519 is a Diffie–Hellman function, not an IND-CCA2 KEM in itself. Used as a DH-KEM (as in HPKE, or in the TLS 1.3 key schedule), its security rests on the strong or gap Diffie–Hellman assumption in the random-oracle model. The "secure if either holds" result needs three things:

- a combiner that hashes both shared secrets **together with the ciphertexts and public keys**, or a construction such as X-Wing whose proof covers the specific components;
- the classical component to be secure under its own assumption (gap-CDH on Curve25519), not "IND-CCA2";
- in TLS 1.3, the analysis covers the whole key schedule with the concatenated secret. That analysis is what RFC 10024 relies on.

### 3. Worst-case to average-case reductions

The vision says that ML-KEM's security "reduces to worst-case lattice problems".

**Qualification:** Regev's and Peikert's reductions (and the module variants by Langlois and Stehlé) are asymptotic, and they lose polynomial factors. ML-KEM's concrete parameters are **not** set by those reductions. They come from cryptanalytic cost estimates (the lattice estimator, core-SVP hardness of primal and dual attacks). The reduction is evidence that the problem family is well-founded. It does not guarantee a security level for the chosen parameters.

### 4. Grover and AES-128

The vision says that Grover's algorithm "halves" AES security, so AES-128 becomes 64-bit secure and should be retired.

**Qualification:** the √N query count ignores two things:

- the serial depth of the Grover iteration;
- the poor parallelisation of Grover search (k machines give only a √k speed-up).

Under realistic depth limits (NIST's MAXDEPTH), attacking AES-128 is far more expensive than 2^64 operations. NIST *defines* post-quantum security Category 1 by the cost of AES-128 key search. AegisQ therefore reports AES-128 as `reduced-margin`, not vulnerable. CNSA 2.0 requires AES-256 as a matter of policy, and organisations under it should follow it.

### 5. QKD composition

The vision argues for QKD as information-theoretically secure.

**Qualification:** QKD's security proofs assume an **authenticated classical channel**. In practice that channel needs pre-shared keys or (post-quantum) signatures, so QKD on its own does not remove the need for PQC. NSA, NCSC (UK), ANSSI and BSI have all published cautions against relying on QKD for national-security or general use. Their reasons include:

- implementation attacks on real hardware;
- point-to-point range limits and trusted relays;
- cost;
- the lack of authentication.

Composition with PQC (XOR or KDF of the two keys) is reasonable defence in depth. It is not a reason to delay the PQC migration.

### 6. Downgrade resistance

The vision proves that a hybrid handshake resists downgrade.

**Qualification:** downgrade resistance comes from the **transcript signature or MAC**. After a CRQC exists, an attacker who can forge the classical server signature (RSA or ECDSA certificate) can rewrite the negotiation and strip the PQ group. Hybrid key exchange protects *today's recorded traffic* against future decryption. Protecting *future handshakes* against active downgrade needs PQ (or hybrid) **authentication**. AegisQ's recommendations therefore treat key exchange and certificates as separate migration tracks.

### 7. Mosca's inequality

The vision presents `X + Y > Z` as a decision rule.

**Refinement:** `Z` is uncertain, so AegisQ treats exposure as the probability `P(Z < X + Y) = F_Z(X + Y)`. For signatures, the relevant horizon is not `X + Y`:

- for authentication it is `min(Y, L)`;
- for non-repudiation it is `Y + S`.

See [SECURITY_ASSUMPTIONS.md](../SECURITY_ASSUMPTIONS.md).

## Claims verified

| Claim | Status |
|---|---|
| FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA) published August 2024 | Correct |
| Hybrid ECDHE-MLKEM for TLS 1.3 (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) | Published as **RFC 10024**; confirmed on rfc-editor.org |
| ML-KEM in CMS (KEMRecipientInfo) | Published as **RFC 9936**; confirmed on rfc-editor.org |
| OpenSSL 3.5 ships ML-KEM, ML-DSA and SLH-DSA, with hybrid groups enabled by default | Correct (OpenSSL 3.5 LTS, April 2025) |
| OpenSSH offers `mlkem768x25519-sha256` (default since 10.0) and `sntrup761x25519-sha512` | Correct |
| Shor's algorithm solves the hidden subgroup problem over finite abelian groups (factoring, discrete logarithm, ECDLP) in polynomial time | Correct |

## Claims not verified

These dated claims in the vision document could not be confirmed from primary sources while this review was written. Check them before quoting them:

- the NIST statements attributed to **October 2026** and **December 2026**;
- **"Project Leap"** and the outcomes attributed to it;
- any specific CRQC arrival dates or qubit counts given as forecasts. AegisQ deliberately ships an *illustrative* curve instead.

## Recommendation

Keep the original-algorithm research described in the vision **out of this repository**. Publish it separately, submit it for peer review, and do not offer it as an AegisQ option until it has survived several years of public cryptanalysis.
