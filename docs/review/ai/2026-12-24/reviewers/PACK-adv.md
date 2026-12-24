# PACK-adv: critical second review of the three policy packs

**Verdict: changes requested for `cnsa-2.0.toml`, `nist-ir-8547.toml` and `eu-pqc-roadmap.toml`.** All 30 entries quote their source word for word, and every date boundary evaluates as written. The faults are in what the rules match, in what some descriptions claim, and in source passages the packs leave out without saying so.

I did not write `reports/PACK-adv.md`: my harness forbids report files, so this message is the whole report. Scripts, downloads and inputs are in `work/PACK-adv/`. The reviewer and the author are both AI models, possibly of the same family.

## Files read
| File | Read | SHA-256 |
|---|---|---|
| `cnsa-2.0.toml` | in full | 16b4a4a0… |
| `eu-pqc-roadmap.toml` | in full | ec275196… |
| `nist-ir-8547.toml` | in full | fc760257… |
| `docs/POLICY.md` | lines 1-187 | ecc6d07b… |
| `crates/aegisq-core/src/algorithm.rs`, `algorithm/names.rs` | in part | not taken |

## Sources
| Source | How fetched | SHA-256 against the pack | Still current on 2026-12-24? |
|---|---|---|---|
| NSA CNSA 2.0 FAQ, Ver. 2.2, 31 pp. | The host answered 403 to curl. Firecrawl `file` format gave the raw PDF. | match (bc430341…) | Yes, as far as I could find. Search showed only 2.2. |
| NIST IR 8547 final, 34 pp. | direct | match (3049cdfd…) | Yes. CSRC lists final 10/27/26 and nothing later. |
| EU roadmap Part 1 v1.1, 17 pp. | direct | match (e76b0ea3…) | Yes, but the same Commission page now also offers an official FAQ of 15.04.2026 (document 132120), which the pack does not mention. See F5. |

I read the CNSA FAQ in full, IR 8547 sections 1-4.2, EU roadmap sections 3-5, and most of the EU FAQ.

## Table of entries
Pages are printed page numbers. "Date" means the day before and the day itself are pending, and the day after is a violation.

**CNSA (`cnsa2-…`)**

| Entry | Quote found | Date | Matches | Verdict |
|---|---|---|---|---|
| quantum-vulnerable-key-establishment | p.17 | ok (see F6) | RSA-OAEP not matched (F7) | low |
| quantum-vulnerable | p.17 | ok | ok | ok |
| aes-256-only | p.17 + p.7 | ok | ok in scans; CBOM names fail (F1) | F1 |
| ml-kem-1024-only | p.17 + p.7 | ok | ok, hybrids included; CBOM `ML_KEM_768` fails | F1 |
| ml-dsa-87-only | p.17 + p.7 | ok | ok in scans; CBOM `MLDSA65` fails | F1 |
| sha-384-or-512 | p.17 + p.8 | ok | misses RIPEMD-128/256, Whirlpool, Tiger, GOST R 34.11 | F1, F2 |
| weaker-key-establishment | p.17 | ok | ok | ok, labelled interpretation |
| old-protocol | p.17 | ok | ok for TLS below 1.2 (F9) | ok, labelled interpretation |
| weaker-key | p.17 | ok | ok | ok |
| no-sha-3 | p.17 + p.14 | ok | ok; hardware exception (p.13) stated | ok |
| other-ciphers | p.17 + p.16 | ok | misses Skipjack; source says "should" (F8) | F1, F2 |
| other-post-quantum | p.17 + p.16 | ok | misses SIKE and Rainbow; "should" (F8) | F2 |

**NIST (`nist-ir8547-…`)**

| Entry | Quote found | Date | Matches | Verdict |
|---|---|---|---|---|
| signatures-deprecated / -disallowed | p.15 | ok | ok | ok |
| key-establishment-deprecated / -disallowed | p.17 | ok | ok | ok |
| other-deprecated / -disallowed | p.13 | ok | ok | ok |
| weaker-key-deprecated / -disallowed | p.13 | wrong for these keys | match ok | F3 |
| old-protocol-deprecated / -disallowed | p.13 | ok | ok (F9) | ok, labelled interpretation |

**EU (`eu-roadmap-…`)**

| Entry | Quote found | Date | Matches | Verdict |
|---|---|---|---|---|
| high-risk | p.6 | ok | ok with a `High-risk*` scope | F5 |
| medium-risk | p.6 | ok | ok | ok |
| software-upgrades | p.7 (also p.9) | ok | ok with a `Firmware*` scope | ok, labelled interpretation |
| high-risk-weaker-key, medium-risk-weaker-key, software-upgrades-weaker-key | p.6 / p.6 / p.7 | see F3 | not run with a scope, except medium-risk | F3 |
| high-risk-old-protocol, medium-risk-old-protocol | p.6 | ok | medium-risk ok; high-risk not run | ok, labelled interpretation |

All `verified_by` fields are empty, as they should be.

## Findings

### F1, medium: the CNSA name rules pass other tools' CBOMs
A lead could argue for high, because the gate passes on trivial input.
- **Where:** `cnsa-2.0.toml:106, 117, 128, 139, 194, 205`.
- **Cause:** for a foreign CBOM the finding keeps the component's raw name, although AegisQ classifies it correctly. The rules match on AegisQ's own spelling.
- **Reproduced:** `aegisq-pin policy check --policy cnsa-2.0.toml in/n4.json --as-of 2032-01-01`. The CBOM holds `SHA1` (OID 1.3.14.3.2.26) and `AES128-GCM` (OID 2.16.840.1.101.3.4.1.6). Result: "passed: 0 violation(s)", exit 0.
- **Also pass:** `SHA256`, `AES128`, `MLDSA65`, `ML_DSA_44`, `ML_KEM_768`, `TripleDES`, `DESede`, `DES-EDE3-CBC`, `arc4`, `slhdsa_sha2_128s`. The family is right in each case (`sha1`, `aes`, `ml-dsa`, …).
- **Not refuted by the docs:** `POLICY.md:23` says such CBOMs are "classified by AegisQ". The only signals are a "best effort" note on stderr and "rules that matched nothing". The NIST and EU packs match on status and family, so they are not affected.
- **Fix:** match `algorithm` against the canonical name as well (engine). Until then, match by family where that is enough (`sha1`, `md5`, `triple-des`, `des`, `rc4`, `blowfish`, `blake`, `cha-cha20`, `slh-dsa`, `fn-dsa`), and state the limit in the header and in POLICY.md.

### F2, medium: the lists do not hold "the names AegisQ knows"
- **Where:** the claim is at `cnsa-2.0.toml:51-52`; the rules are at 139, 194 and 205.
- **Reproduced with a Java file:** Skipjack, RIPEMD-128, Whirlpool, Rainbow and SIKE. The scan rates Skipjack and SIKE critical, `classically-broken`. The pack at 2032-01-01 gives 0 violations, exit 0.
- **Also missed:** RIPEMD-256, Tiger, GOST R 34.11. In a CBOM, `RIPEMD` and `Classic-McEliece` (hyphen) also pass.
- **Effect:** a broken cipher passes where AES-128 fails, which is the outcome the header says the `weaker-key` rules prevent.
- **Undisclosed as well:** UMAC-64 passes. Other MACs (KMAC, Poly1305, SipHash) and password hashes (scrypt, Argon2) pass when read from a CBOM. The header names only HMAC, HKDF and PBKDF2.
- **Fix:** add `Skipjack`, `RIPEMD*`, `Whirlpool`, `Tiger`, `GOST R 34.11*`, `SIKE*`, `Rainbow*`. Add a test that runs every name AegisQ can produce against the pack. List the MACs and KDFs under "Left out".

### F3, medium: the NIST and EU packs present already-disallowed keys as merely pending
- **Where:** `nist-ir-8547.toml:124-155`; EU weaker-key rules at 101, 125 and 147.
- **What is wrong:** the output for RSA-1024 is "deprecated after 2030" and "disallowed after 2035". IR 8547 Tables 2 and 4 cover only strengths of 112 bits and above. SP 800-131A Rev. 2, to which IR 8547 defers for the status terms (p.14), already lists RSA below 2048 bits as Disallowed for signature generation and key establishment. AegisQ's own code comment in `algorithm.rs` says the same.
- **Reproduced:** an RSA-1024 certificate with the NIST pack and `--fail-on high`, the setting the header recommends, exits 0 on 2026-12-24, 2031-01-01 and 2035-12-31.
- **Why the header does not cover it:** it calls the rule "an interpretation" but never says these keys are disallowed today. Only the CNSA pack carries the "Pending does not mean allowed" warning.
- **Fix:** in the NIST pack, make it an undated `high` rule with SP 800-131A as its source (allowing for legacy verification), or say in the description that these keys are already disallowed. Put the "pending" warning in all three packs.

### F4, low: CNSA 1.0, which applies now, is only in a comment
- **Where:** `cnsa-2.0.toml:23-26`.
- FAQ p.24 says "Currently, compliant devices should be using either Curve P-384, RSA with at least a 3072-bit modulus, or an NSA-approved alternative", and that exemptions for small curves were revoked. No rule encodes this, and "Left out on purpose" does not list it. Reports show P-256, RSA-2048 and even RSA-1024 as passed or pending today.
- **Fix:** add the omission to the "Left out" list and to `description`, which users see in the output.

### F5, low: the EU definition of high risk is incomplete, and the official FAQ is not mentioned
- **Where:** `eu-pqc-roadmap.toml:14-17`.
- The header gives only the confidentiality test (p.8). Page 10 adds a second route: transition effort over 8 years with high impact, "for example for securing software updates". A user scoping by the header would leave such systems in the 2035 rule.
- The FAQ of 15.04.2026 (document 132120) works through the store-now-decrypt-later case as confidentiality needed "after 2035", giving a high risk level (2.1). It also confirms that the deadlines apply to deployment (4.1).
- **Fix:** quote p.10 and cite the FAQ.

### F6, low: the CNSA pack omits the source's stronger 2030 statements
- **Where:** `cnsa-2.0.toml:40-43`.
- The header says the 2030 date is about equipment that "cannot support" CNSA 2.0. The FAQ also says:
  - "NSA expects these equipment transitions to be completed by December 31, 2030, as mandated in CNSSP 15" (p.19).
  - CNSSP 15 "mandates transition no later than 2030" (p.9).
  - "the 2030 deadline for full QR" (p.18).
- The 2031 rules for signatures and parameters are defensible from p.17, but the reader should know the source is not uniform.
- The pack also omits that firmware roots of trust are expected "at the present time" (p.15) and that new products must not rely on a non-QR root from 2027 (p.24).

### F7, low: RSA encryption escapes the 2030 CNSA rule
- **Where:** `cnsa-2.0.toml:84`.
- `Cipher.getInstance("RSA/ECB/OAEP…")` gets the usage `data-encryption`, so it is flagged only from 2032-01-01. The quoted sentence is about encryption being quantum-resistant by default.
- **Fix:** add `data-encryption` to `usage`, or disclose the gap.

### F8, low: wording and attribution
- **"Should" mapped as a requirement** (lines 199, 210): "Other algorithms should not be employed" is weaker than the mandate it is joined to. The same answer on p.16 has a firmer sentence: "If a commercial product does not use CNSA 2.0 algorithms, it cannot be used to protect NSS unless NSA has provided specific written guidance otherwise." For post-quantum schemes, p.11 on SLH-DSA is more direct.
- **Quote order:** "[...]" joins p.17 to earlier pages (7, 8, 14, 16), so the order is reversed. The header explains the join for the table rows only. Give both page numbers in each entry.
- **Composite signatures:** ML-DSA-87+ECDSA-P384 passes. The header discloses only the ML-KEM-1024 hybrids. FAQ p.30 says NSS PKI "should not use novel mechanisms to support multiple algorithms within a single certificate".
- **NIST header, lines 39-45:**
  - The TLS 1.3 date comes from Executive Order 14306 and M-26-15, not 14412.
  - The 2030 key-establishment duty also covers "other systems with highly sensitive data" (p.17), which the header leaves out.
  - It does not say that deprecated algorithms may still be used (pp.14-15, 17).

### F9, info: TLS 1.2 only
An nginx file with just `ssl_protocols TLSv1.2` gives no finding, so all three packs pass it on 2040-01-01. The `old-protocol` rationale ("only quantum-vulnerable key exchange") arguably fits TLS 1.2 too. State the limit.

### F10, info: a CBOM without occurrences
Outside the packs: a CBOM whose components have no `evidence.occurrences` gives `passed: true` and exit 0, with only a stderr note that 179 assets were "not compared". The policy-engine reviewer should look at it.

## What held
- **Quotes:** all 30, checked by script against the PDF text, ignoring line breaks, hyphens and ligatures.
- **Dates:** each pack run on 30 and 31 December and 1 January around 2030, 2031 and 2035.
- **CNSA, scanned files:**
  - Flagged: AES-128, SHA-1, SHA-256, SHA3-256, ML-KEM-512/768, ML-DSA-44/65 (composites too), HashML-DSA, SLH-DSA, X25519MLKEM768, sntrup761x25519, RSA, P-256, P-384, a SHA-1-signed RSA certificate.
  - Passed: AES-256, SHA-384, ML-KEM-1024, ML-DSA-87.
  - Passed as the header discloses: SecP384r1MLKEM1024, LMS, XMSS, HSS, XMSS^MT, unsized AES, ML-KEM and ML-DSA.
- **NIST and EU:** no hybrid, post-quantum or symmetric finding is matched.
- **EU scopes:** `High-risk*` and `Firmware*` rules become violations on 2031-01-01. Without such scopes the 2030 rules match nothing, as documented.

## Limits
- RSA-3072 and AES-192 were tested through a CBOM only, because the scan reports Java RSA key generation without its size.
- EO 14412, OMB M-26-15 and CNSSP 15 were not read.
- Of SP 800-131A Rev. 2 I searched only the relevant tables.
- I did not open old findings, RESPONSE.md or other reviewers' reports.
