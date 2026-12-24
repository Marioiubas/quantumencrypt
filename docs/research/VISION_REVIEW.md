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

NIST IR 8547 in its final form is dated October 2026 (CSRC lists it as published on 10/27/26). Whether it is the statement the vision attributes to October 2026 has not been checked.

## Timeline packs: unverified items

The example timeline packs in `examples/policies/` (workstream 05-04) were written by an agent from the primary sources, read on 2026-12-07. **No entry has been verified by a person**: every `verified_by` is empty, every output names the pack UNREVIEWED, and `cargo xtask policy-packs --release` fails until a person has checked each entry. Every entry quotes the sentence it rests on; a check of the quotes against the agent's own text extraction of each source found them verbatim, but that is not verification.

Unverified, entry by entry (32 entries; 17 of them are of 2026-12-23 and 2026-12-24, after the reviews in `docs/review/ai/2026-12-23/policy-packs.md` and `docs/review/ai/2026-12-24/policy-packs.md`, which found that a weaker key passed where a stronger one failed):

- `nist-ir-8547.toml` (12 entries): keys below 112 bits of security and signatures with SHA-1, disallowed today, from NIST SP 800-131A Revision 2 (March 2019; the date under `after` is the end of the month of publication, since the document names none); deprecation after 2030 and disallowance after 2035 of quantum-vulnerable signatures (Sec. 4.1.1), key establishment (Sec. 4.1.2) and other public-key uses (Sec. 4), from the final NIST IR 8547 PDF. The entries for keys that are already classically broken and for SSL and TLS before 1.2 are an interpretation: Tables 2 and 4 start at 112 bits of security.
- `cnsa-2.0.toml` (12 entries): the December 31, 2030 and December 31, 2031 dates and the CNSA 2.0 algorithm table, from the CNSA 2.0 FAQ, "October 2026 Ver. 2.2" (U/OO/6072712-26, PP-26-3194, 31 pages, SHA-256 `bc430341c4ae2ca9af723dc4425a05f2d6dfc8e401bf36c3827e17b01362c60d`). The PDF host refused a direct download, so the file came through a fetching service: compare its hash with a copy from the host. On 2026-12-24 an agent compared every quote and page number of the pack with that file again. The 2030 rules are an interpretation: the source's date is about equipment and services that cannot support CNSA 2.0.
- `eu-pqc-roadmap.toml` (8 entries): the end-2030 (high-risk use cases, software and firmware upgrades) and end-2035 (medium-risk use cases) milestones, from Part 1, Version 1.1 (11.06.2025). The EU page was updated in September 2026; whether a later version or a Part 2 changes these dates has not been checked.

Left out, because the date was not in a primary source that was read, or could not be mapped without guessing:

- the federal deadlines that NIST IR 8547 cites from Executive Order 14412 and OMB M-26-15 (key establishment by December 31, 2030 and signatures by December 31, 2031 for high value assets and high impact systems; TLS 1.3 support by January 2, 2030): the order and the memorandum were not read;
- NIST's 112-bit symmetric standards that "will be disallowed in 2030": the sentence does not say whether that is the start or the end of 2030;
- SHA-1 after 2030 (NIST IR 8547 footnote 4): not a post-quantum transition date;
- CNSA 2.0's January 1, 2027 date for new acquisitions, late-2027 archiving of product certificates, and the 2027 date for roots of trust in new products: procurement and product dates a scan cannot see;
- CNSA 2.0's position on LMS and XMSS (any parameter choice is accepted for signing software and firmware, but not HSS and XMSS^MT, p. 11), and on the hashes inside HMAC, HKDF and PBKDF2 (p. 14): AegisQ does not tell these apart;
- the EU roadmap's 31.12.2026 milestone (organisational First Steps) and its low-risk use cases ("as much as feasible" by 31.12.2035).

## Recommendation

Keep the original-algorithm research described in the vision **out of this repository**. Publish it separately, submit it for peer review, and do not offer it as an AegisQ option until it has survived several years of public cryptanalysis.
