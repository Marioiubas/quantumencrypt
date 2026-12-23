# PACK-r1: standards checker (AI review; not a person's verification)

All sources fetched 2026-12-23 (UTC). `verified_by` must stay empty on the strength of this report: the packs reserve it for a person.

## Read

| File (pinned tree 63ed8187ff8c) | SHA-256 | Lines read |
|---|---|---|
| examples/policies/cnsa-2.0.toml | 30f01d9893455376d1ed82d57d9f7b2cef7a123b49b8481726aa158fe0d0258b | all 120 |
| examples/policies/eu-pqc-roadmap.toml | 8b7920ca370bdf60d0731ab54202a92bd5976e188fb17665f0a026c1f19b069a | all 83 |
| examples/policies/nist-ir-8547.toml | 0e3c804fa42b6a5deabafb4ccd3fb775409723b088703118bfc6bfbcfbe5ed16 | all 112 |
| crates/aegisq-policy/src/rules.rs | 43396454a855e26302103fd9753b096d69e9ce5d4e2d9a92859901846dee4a75 | matching and validation, about 60-900 of 1543 |
| crates/aegisq-policy/src/risk.rs | a08b0c3fb6dfbbe9d116cddce636fa4d1292c294f0ba18caf3aae7f813f3a1cc | 85-175 of 567 |
| crates/aegisq-core/src/algorithm.rs | 106518a1849e261791f6e8ec57ca5db713c9ff71409f6b3662a4d6bd55af1b47 | 56-990 of 1164 |
| crates/aegisq-core/src/finding.rs | 4a786d265479fcdc49aaf39c7737ea88dde7182e18919529d9939a0142eeba71 | 16-61 of 353 |

### Sources

| Source | URL | How opened | SHA-256 | Version / newer version |
|---|---|---|---|---|
| CNSA 2.0 FAQ (cited) | https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSA_CNSA_2.0_FAQ_.PDF | Direct curl: HTTP 403. Original PDF bytes obtained from this official URL through firecrawl (`file` format, HTTP 200, no cache). Not a mirror; the hash is of the file the fetch service delivered. | bc430341c4ae2ca9af723dc4425a05f2d6dfc8e401bf36c3827e17b01362c60d | **October 2026 Ver. 2.2**, U/OO/6072712-26, PP-26-3194, 31 pp., PDF created 2026-10-13. `.../CSI_CNSA_2.0__FAQ_v2.2.PDF` in the same folder is byte-identical. No newer version found by a search of nsa.gov / defense.gov. |
| CNSA 2.0 CSA (cross-check, not cited by the pack) | https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF | as above | 5abe0a74a66d146b6e617ffad981ecf35bd608714aa8d1441c8f444e9c322c55 | File served is PP-22-1338, Sep 2022, Ver. 1.0. Whether a newer CSA exists was not established. |
| EU roadmap (cited) | https://ec.europa.eu/newsroom/dae/redirection/document/117507 | direct curl, 200 | e76b0ea3abe5606e71d49c154a2fe1422413b5c31d0cc8dbf87a74263ead00ea | Part 1, Version 1.1, 11.06.2025, 17 pp. The Commission's library page (updated 3 Sep 2026) still links this file. Its policy page (updated 22 Dec 2026) says a second deliverable is in work; none is linked. |
| EU roadmap FAQ (cross-check) | https://ec.europa.eu/newsroom/dae/redirection/document/132120 | direct curl | 3a9bb70e10129d08522bd4c4a2d37c1efeb51d65cc4b2a2cf1a0cdfd4ad5a43f | Repeats the same dates (answers 2.5, 2.6). |
| NIST IR 8547 final (cited) | https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf | direct curl, 200 | 3049cdfdd7c20417cf588a3d55ace6e8813982d1499502b7ef69e9593b2dc280 | Final, October 2026; CSRC history: draft 11/12/24, final 10/27/26. No later version or errata listed. |
| NIST IR 8547 ipd (superseded; comparison only) | https://nvlpubs.nist.gov/nistpubs/ir/2024/NIST.IR.8547.ipd.pdf | direct curl, 200 | bed27fff9520b6e02e0919d43bbe0942eb567644dd933100fda0b07f6a18a2dc | Nov 2024. The ipd deprecated only the 112-bit level after 2030; the final deprecates every listed parameter set. The pack correctly follows the final. |

## Verdicts

| Path | Verdict | Reason |
|---|---|---|
| examples/policies/cnsa-2.0.toml | CHANGES REQUESTED | 4 VERIFIED, 2 DISCREPANCY (PACK-r1-1, -3) |
| examples/policies/eu-pqc-roadmap.toml | CHANGES REQUESTED | 3 DISCREPANCY (PACK-r1-1, -2) |
| examples/policies/nist-ir-8547.toml | CHANGES REQUESTED | 4 VERIFIED, 2 DISCREPANCY (PACK-r1-1) |

All 15 dates are correct. All 15 quotes are verbatim (only line-break hyphens, ligatures and marked `[...]` differ). Every discrepancy is in the mapping. Page numbers below are the printed ones (NIST: PDF page = printed + 7).

| Entry | Result | Date | Quote, page and section | Mapping / wording |
|---|---|---|---|---|
| cnsa2-quantum-vulnerable-key-establishment | VERIFIED | 2030-12-31 ok | verbatim, p. 17, Timeframe, "What is NSA's recommended timeframe" | Labelled an interpretation. Supported by p. 22 (NSS "are required to have QR encryption in place no later than when the EO requires", i.e. end of 2030). Note: p. 17 allows exceptions, p. 29 the IKEv2 case. |
| cnsa2-quantum-vulnerable | DISCREPANCY | 2031-12-31 ok | verbatim, p. 17, same answer | Misses Shor-breakable items whose effective status is `classically-broken` (PACK-r1-1). |
| cnsa2-aes-256-only | VERIFIED | ok | p. 17 + table, AES row, p. 7 | Catches AES-128/192 in every mode. AES of unknown key size is not flagged. See PACK-r1-5. |
| cnsa2-ml-kem-1024-only | VERIFIED | ok | p. 17 + ML-KEM row, p. 7 | Catches 512/768 alone and in ML-KEM hybrids. See PACK-r1-4 for Kyber names. |
| cnsa2-ml-dsa-87-only | VERIFIED | ok | p. 17 + ML-DSA row, p. 7 | Catches 44/65. See PACK-r1-4 for HashML-DSA and Dilithium names. |
| cnsa2-sha-384-or-512 | DISCREPANCY | ok | p. 17 + SHA row, p. 8 | SHA-512/224 and SHA-512/256 can never match (PACK-r1-3). |
| eu-roadmap-high-risk | DISCREPANCY | end of 2030 ok | verbatim, p. 6, Sec. 4.1 | Hybrids rightly excluded, scope glob disclosed. Misses as PACK-r1-1. |
| eu-roadmap-medium-risk | DISCREPANCY | end of 2035 ok | verbatim, p. 6, Sec. 4.1 | Over-reach to every finding is disclosed. Misses as PACK-r1-1. |
| eu-roadmap-software-upgrades | DISCREPANCY | 31.12.2030 ok | both parts verbatim, p. 7, Sec. 4.1 box (second part also p. 9, Sec. 4.2) | Rule can never match a scan (PACK-r1-2). |
| nist-ir8547-signatures-deprecated | DISCREPANCY | after 2030 ok | verbatim, p. 15, Sec. 4.1.1 | Table 2 names ECDSA and RSA >= 112 bits, EdDSA >= 128 bits, all "Deprecated after 2030 / Disallowed after 2035". An RSA-2048 certificate signed with SHA-1 is missed (PACK-r1-1). |
| nist-ir8547-signatures-disallowed | DISCREPANCY | after 2035 ok | same | same |
| nist-ir8547-key-establishment-deprecated | VERIFIED | after 2030 ok | verbatim, p. 17, Sec. 4.1.2 | Table 4 (pp. 16-17): FF DH and MQV, EC DH and MQV, RSA, all >= 112 bits. X25519/X448 are not in the table but fall under the quoted "all quantum-vulnerable cryptography". AegisQ does not recognise the name MQV. |
| nist-ir8547-key-establishment-disallowed | VERIFIED | after 2035 ok | same | same |
| nist-ir8547-other-deprecated | VERIFIED | after 2030 ok | verbatim, p. 13, Sec. 4 | With the other rules it covers all seven usages, each finding once per date. |
| nist-ir8547-other-disallowed | VERIFIED | after 2035 ok | same | same |

Action/severity: the sources set no severity and each header says so. `deny` at `medium` for deprecation is stricter than NIST's definition ("may be used, but there is some security risk", p. 14); the header explains `--fail-on high`, but without that flag a deprecated match exits 1.

## Findings

### PACK-r1-1: Shor-breakable cryptography that is also classically broken passes the "no quantum-vulnerable" rules
- Severity: medium
- Where: cnsa-2.0.toml `cnsa2-quantum-vulnerable`; eu-pqc-roadmap.toml `eu-roadmap-high-risk`, `eu-roadmap-medium-risk`; nist-ir-8547.toml `nist-ir8547-signatures-*`. Cause: `match.status = ["quantum-vulnerable"]` with risk.rs:101 `effective_status` (a certificate takes the worst status of its two algorithms) and algorithm.rs:208, 239 (RSA/DH below 2048 bits are `classically-broken`; DSA too).
- Input: a self-signed RSA-2048 certificate with a SHA-1 signature, alone in a directory; `scan --json`, then `policy check --as-of 2036-01-01`.
- Observed: exit 0 and no entries with all three packs. An RSA-1024 certificate and an FFDH-1024 algorithm finding are also unmatched.
- Expected: a violation. NIST Table 2 lists RSA >= 112 bits, and CNSA (p. 7) says RSA and ECC must be replaced.
- Limits: the scan itself still reports the item as classically broken. For FFDH-1024 in SSH/TLS config, a separate protocol finding is still flagged. For NIST, keys under 112 bits are outside Tables 2 and 4; the RSA-2048 certificate is not.
- Verified: reproduced.
- Fix: add a companion rule per date with `status = ["quantum-vulnerable", "classically-broken"]` and `family = ["rsa","dsa","dh","ecdsa","ecdh","ed-dsa","xdh"]`, keeping the status-only rule for protocol and library findings that have no algorithm. That match flagged all three items in a test. Otherwise state the gap in the headers and docs/POLICY.md.

### PACK-r1-2: `eu-roadmap-software-upgrades` can never match a scan
- Severity: medium
- Where: eu-pqc-roadmap.toml, `usage = ["code-or-document-signing"]`; repeated as a working check in docs/POLICY.md ("quantum-vulnerable code signing after the end of 2030").
- Observed: no detector or probe assigns `CodeOrDocumentSigning`; the only uses in crates/*/src are its definition, risk.rs and cbom.rs. CBOM import sets usage unknown. Python code signing firmware with ECDSA and RSA is reported as `authentication`/`unknown`; at 2031-01-01 the EU pack exits 0 with only 2035 entries pending.
- Expected: a violation, or a clear statement that the rule needs input AegisQ does not produce.
- Also: the source says quantum-safe upgrades are "enabled by default"; it does not here forbid classical signing, and it does not mention documents. Unlike the CNSA 2030 rule, this one is not labelled an interpretation. The signature reading is supported by p. 9 ("should incorporate post-quantum signature schemes") and p. 10.
- Verified: reproduced, and by source search.
- Fix: match signature usages within a user-named scope or paths (for example `scope = "Firmware*"`), label it an interpretation, and correct docs/POLICY.md.

### PACK-r1-3: SHA-512/224 and SHA-512/256 are never flagged, though the rule names them
- Severity: medium
- Where: cnsa-2.0.toml `cnsa2-sha-384-or-512`; cause algorithm.rs:579-600 (`sha2_bits` maps any name containing `sha512` to SHA-512).
- Input: Java `MessageDigest.getInstance("SHA-512/256")` and `("SHA-512/224")`, as of 2032-01-01.
- Observed: both reported as `SHA-512`, quantum-resistant, 256 bits; CNSA pack exit 0. `classify SHA-512/256` agrees.
- Expected: the violation the description promises. The FAQ (p. 8) allows only SHA-384 or SHA-512.
- Also: `HMAC-SHA-256` (family `hmac`) is not matched, though p. 14 says DRBGs and KDFs must be composed of CNSA 2.0 hashes or block ciphers; the header does not disclose this.
- Verified: reproduced.
- Fix: recognise the truncated variants in aegisq-core; until then remove them from the description. Disclose or map HMAC.

### PACK-r1-4: algorithms the FAQ rejects pass the CNSA pack, and the "left out" list does not say so
- Severity: low
- Source: SLH-DSA "not approved for any use in NSS" (p. 11); HSS and XMSS^MT "not allowed" (p. 11); HashML-DSA not at present (p. 15); FN-DSA not anticipated (p. 15); non-FIPS CRYSTALS-Kyber/Dilithium not compliant (pp. 10-11); non-CNSA algorithms in general cannot protect NSS without written guidance (p. 16), which covers ChaCha20-Poly1305.
- Observed: SLH-DSA and ChaCha20-Poly1305 findings gave no entry. `Kyber1024` is named ML-KEM-1024, `Dilithium5` and `HashML-DSA-87` ML-DSA-87, which no rule matches. LMS, HSS and XMSSMT are unrecognised.
- Verified: reproduced (scan or `classify`).
- Fix: add rules for families `slh-dsa`, `fn-dsa` and `cha-cha20`; list the rest under "Left out on purpose".

### PACK-r1-5: AES-128/192 and SHA-256 are shown as "pending until 2031", though CNSA 1.0 already excludes them
- Severity: low
- Source: CSA Ver. 1.0, Table V, p. 10: CNSA 1.0 is AES-256 and SHA-384; p. 4: "In the interim, CNSA 1.0 compliance continues to be required."
- Effect: the 2031 date is right for the CNSA 2.0 mandate, but an NSS reader could take "pending" as permission.
- Fix: one header sentence, or undated rules for NSS estates.

### PACK-r1-6: false statements about the CNSA source in the pack header and docs
- Severity: low
- Where: cnsa-2.0.toml header; docs/research/VISION_REVIEW.md "Timeline packs".
- Observed: "The FAQ carries no version date". Every page footer reads "October 2026 Ver. 2.2". The PDF predates the pack's `retrieved = 2026-12-07`. "Not clean enough to quote" (SHA-3/SHAKE, LMS/XMSS) does not hold for the PDF: p. 14 "No, neither SHA-3 nor SHAKE are approved for use in CNSA 2.0 as a general-purpose hash algorithm", and p. 11 "any choice of XMSS or LMS satisfies CNSA 2.0 requirements".
- Fix: record version, document number and SHA-256. Add a SHA-3 rule if wanted; p. 13 allows SHA3-384/512 for internal hardware integrity.

## Questions answered
- Dates: all correct. "After 2030" as `after = 2030-12-31` gives exit 0 on 2030-12-31 and 1 on 2031-01-01 (run on the NIST pack).
- Quotes: all verbatim, by automated page search plus reading.
- Newer versions: none found for the FAQ, the EU roadmap or IR 8547. An EU second deliverable is announced, not published.
- Header side claims checked and correct: NSA mandate only on NSS (FAQ p. 6); 1 January 2027 acquisitions (p. 17) and late-2027 archiving (p. 18); EO 14412 / M-26-15 dates and TLS 1.3 by 2 January 2030 as cited by NIST (p. 13); 112-bit symmetric "disallowed in 2030" and SHA-1 footnote 4 (p. 18); EU low-risk "as much as feasible" (p. 7).

## Considered and rejected
- NIST rules should split 112-bit and 128-bit: true of the ipd only; the final has one schedule.
- CNSA key-establishment rule rejected because the first quoted sentence is about equipment: labelled an interpretation, and p. 22 supports it.
- CNSA rules wrongly flag NSA's IKEv2 profile (CNSA 1.0 plus ML-KEM-1024, p. 29): AegisQ has no IPsec config parser, so not demonstrated; worth a header note.
- EU rules flag hybrids: tested, they do not.
- EU high-risk rule matches nothing by default: disclosed in its description and header.

## Not checked
- EO 14412, OMB M-26-15, CNSSP 15 and NSM-10 themselves; only what NIST and NSA say about them.
- Whether the CSA has a version after Ver. 1.0.
- Detector recall in general, rules.rs tests, xtask policy-packs, AI rules.
- The FAQ hash against a direct download, because the host refuses this machine.
