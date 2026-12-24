# PACK-adv: adversarial second check of the 15 timeline entries

## Read
| File | SHA-256 | Lines |
|---|---|---|
| examples/policies/cnsa-2.0.toml | 30f01d9893455376d1ed82d57d9f7b2cef7a123b49b8481726aa158fe0d0258b | 120, all |
| examples/policies/eu-pqc-roadmap.toml | 8b7920ca370bdf60d0731ab54202a92bd5976e188fb17665f0a026c1f19b069a | 83, all |
| examples/policies/nist-ir-8547.toml | 0e3c804fa42b6a5deabafb4ccd3fb775409723b088703118bfc6bfbcfbe5ed16 | 112, all |

Sources (title page, version, date and page count checked):
- NIST IR 8547 final, October 2026, 34 PDF pages, 3049cdfd...c280. Fetched again from the cited URL: identical bytes. Not the withdrawn 2024 draft.
- EU roadmap Part 1, Version 1.1, 11.06.2025, 17 pages, e76b0ea3...00ea. Fetched again from the cited URL: identical bytes.
- NSA CNSA 2.0 FAQ, "October 2026 Ver. 2.2", U/OO/6072712-26, PP-26-3194, 31 pages, bc430341...c60d. The cited URL answers 403 to this machine, so the match between file and URL is NOT confirmed; identity rests on title, document number and matching quotes.

## Verdicts
| Path | Verdict | Reason |
|---|---|---|
| cnsa-2.0.toml | CHANGES REQUESTED | dates and quotes correct; PACK-adv-1, -3, -4 |
| eu-pqc-roadmap.toml | CHANGES REQUESTED | dates and quotes correct; PACK-adv-1; one rule can never match (PACK-adv-2) |
| nist-ir-8547.toml | CHANGES REQUESTED | dates and quotes correct; PACK-adv-1 |

### Per entry
Quotes compared by script with pdftotext output, whitespace and line-break hyphens normalised: all 15 verbatim ("[...]" parts compared separately). Pages are printed page numbers.

| Entry | Date, quote, section | Mapping |
|---|---|---|
| nist signatures-deprecated | correct; Sec. 4.1.1 and Table 2, p. 15 | wrong: -1 |
| nist signatures-disallowed | correct; same | wrong: -1 |
| nist key-establishment-deprecated | correct; Sec. 4.1.2 p. 17, Table 4 pp. 16-17 | wrong: -1 (FFDH-1024 only; Table 4 itself starts at 112 bits) |
| nist key-establishment-disallowed | correct; same | wrong: -1 (same limit) |
| nist other-deprecated | correct; Sec. 4, p. 13 | wrong: -1 |
| nist other-disallowed | correct; same | wrong: -1 |
| cnsa2 QV key establishment | correct; Timeframe, p. 17. Interpretation disclosed, and better supported on p. 22 ("required to have QR encryption in place no later than" the EO date, end of 2030) | wrong: -1 |
| cnsa2 quantum-vulnerable | correct; p. 17, also p. 20 | wrong: -1 |
| cnsa2 aes-256-only | correct; pp. 17 and 7 | agree-correct (date caveat: -5) |
| cnsa2 ml-kem-1024-only | correct; pp. 17 and 7 | agree-correct |
| cnsa2 ml-dsa-87-only | correct; pp. 17 and 7 | agree-correct |
| cnsa2 sha-384-or-512 | correct; pp. 17 and 8 | wrong: -3 |
| eu high-risk | correct; Sec. 4.1, p. 6 | wrong: -1 |
| eu medium-risk | correct; same | wrong: -1 |
| eu software-upgrades | correct; p. 7, again p. 9 | wrong: -2 |

## Findings
### PACK-adv-1 Weakest public-key cryptography passes every pack (medium)
- Where: all 11 rules with `status = ["quantum-vulnerable"]`: nist 51,62,73,84,95,106; cnsa 59,70; eu 55,66,77.
- Input: one-file projects, `--as-of 2036-01-01`.
- Observed: RSA-2048/SHA-256 certificate exits 1 in all three packs. RSA-1024 certificate, RSA-1024 in Python, RSA-2048 certificate signed with SHA-1, and DSA-2048 certificate each exit 0 in all three. Effective status is one value and `classically-broken` replaces `quantum-vulnerable` (rules.rs, `matches`). FFDH-1024 is missed the same way as an algorithm finding (its protocol finding still matches).
- Expected: match. EU p. 6 names "RSA or any discrete logarithm based mechanism". CNSA p. 7: RSA and ECC need replacing at any size. NIST Table 2 covers RSA >= 112 bits, which includes the RSA-2048 key in the SHA-1 certificate; Sec. 4 covers all quantum-vulnerable public-key cryptography. No header mentions the gap.
- Verified: reproduced.
- Fix: `status = ["quantum-vulnerable", "classically-broken"]` plus `family = ["rsa","dsa","dh","ecdsa","ecdh","ed-dsa","xdh"]`. A trial rule of this form caught all four inputs. Findings without an algorithm (protocol) need the existing status-only rule kept beside it. Add regression tests.

### PACK-adv-2 eu-roadmap-software-upgrades can never match a scan (medium)
- Where: eu-pqc-roadmap.toml:77, `usage = ["code-or-document-signing"]`.
- Observed: no detector assigns `Usage::CodeOrDocumentSigning`; outside tests it occurs only in finding.rs:26,40, risk.rs:142 and cbom.rs:104. A certificate with extendedKeyUsage=codeSigning is reported as `authentication`; at 2031-01-01 the EU pack passes with exit 0.
- Expected: a violation after 2030, or a statement that the rule is inert. The pass reads as "firmware signing milestone met".
- Verified: reproduced for the certificate; reasoned from a source search for the rest.
- Fix: emit the usage (at least for the codeSigning EKU), or map the entry to a user-named scope as the high-risk rule does, and say so. If the usage is emitted, note that it also covers document signing, which the source sentence does not.

### PACK-adv-3 cnsa2-sha-384-or-512 misses SHA-1 and never sees truncated SHA-512 (medium)
- Where: cnsa-2.0.toml:114, `family = ["sha2"]`, globs "SHA-512/224", "SHA-512/256".
- Observed: SHA-1 exits 0 in 2036. Java `SHA-512/256` and `SHA-512/224` are reported as `SHA-512`, exit 0; `sha2()` in algorithm.rs:467 has no truncated names, so those two globs are dead for scans.
- Expected: the SHA row (p. 8) allows only SHA-384 and SHA-512.
- Verified: reproduced.
- Fix: add family `sha1` and glob `SHA-1`; give the truncated variants their own names in the scanner.

### PACK-adv-4 CNSA pack passes other unapproved algorithms without saying so (low)
- Observed: ChaCha20-Poly1305 and SLH-DSA exit 0 in 2036. The FAQ says SLH-DSA "is not approved for any use in NSS" (p. 11) and "Other algorithms should not be employed" (p. 16). SHA3-256 and HMAC-SHA-256 also match nothing; for the latter see p. 14 on KDFs and DRBGs. The "Left out" list names only SHA-3/SHAKE, LMS/XMSS and hybrids.
- Fix: add rules, or list these as left out. The SHA-3 answer is clean text in the PDF (pp. 13-14), so that stated reason no longer holds.

### PACK-adv-5 "Pending" hides requirements already in force (low)
- CNSA p. 24: compliant devices should currently use P-384, RSA >= 3072 or an approved alternative. The pack lists P-256 and RSA-2048 as pending until 2031. P. 23 says the CNSA 2.0 symmetric algorithms are essentially those of CNSA 1.0, so 2031 is the outer bound for AES-256 and SHA-384, not a grace period.
- Fix: say so in the header.

### PACK-adv-6 False provenance statement (low)
- cnsa-2.0.toml:15 says the FAQ "carries no version date"; VISION_REVIEW.md:104 repeats it. Every page footer reads "October 2026 Ver. 2.2".
- Fix: cite Ver. 2.2, October 2026, and drop the note about the conversion once the PDF is the checked text.

## Questions answered
- Deprecated vs disallowed: mapped correctly. NIST p. 14: deprecated may be used with risk; disallowed is no longer allowed.
- "By" vs "after": correct. Boundary tests: nothing violated on 2030-12-31; 2030 rules fire 2031-01-01, 2031 rules 2032-01-01, 2035 rules 2036-01-01.
- Systems: CNSA is for NSS only (p. 6, stated). EU is a recommendation (pp. 5-6, stated); the EU FAQ of 15.04.2026, 4.1, says the deadlines apply to deployment. NIST pp. 13, 15, 17: earlier dates for high value assets, high impact systems and other highly sensitive systems; the header omits the last group.
- Matched as expected: RSA-2048, ECDSA P-256, Ed25519, X25519, DH, ECDH (NIST, EU, CNSA); AES-128/192, SHA-224/256, ML-KEM-768, X25519MLKEM768, SecP256r1MLKEM768, ML-DSA-65 (CNSA). Not matched, correctly: AES-256, SHA-384/512, ML-KEM-1024, SecP384r1MLKEM1024, ML-DSA-87.
- EU high-risk glob: works case-insensitively with scope "high-risk archive". Without such a scope it matches nothing (documented).

## Considered and rejected
- X25519 is not named in NIST Table 4: the Sec. 4.1.2 sentence covers all quantum-vulnerable cryptography.
- ML-KEM-768 hybrids flagged by CNSA: documented, and consistent with ML-KEM-1024 for all levels.
- Deprecated and disallowed rules both fire after 2035: harmless, severities differ.
- NIST quotes not found by exact search: only line-break hyphens in "quantum-vulnerable".
- "Disallowed in 2030" for 112-bit symmetric standards left out: the sentence (p. 18) is ambiguous as stated.

## Not checked
- The NSA PDF against the cited URL (403). CNSSP 15, EO 14412, OMB M-26-15, SP 800-131A. Third-party CBOM input. KMS and binary detectors at run time. Severity choices.
