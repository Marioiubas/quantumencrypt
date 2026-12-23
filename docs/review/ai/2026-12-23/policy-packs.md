# Policy packs: each entry against its primary source

AI check, done twice and separately: [PACK-r1](reviewers/PACK-r1.md) (standards checker) and [PACK-adv](reviewers/PACK-adv.md) (tried to find errors). Checkers and author are AI models, possibly of the same family. This is no `verified_by`, and none was written.

| Pack | SHA-256 | Verdict |
|---|---|---|
| `examples/policies/cnsa-2.0.toml` | `30f01d9893455376d1ed82d57d9f7b2cef7a123b49b8481726aa158fe0d0258b` | **changes requested** |
| `examples/policies/eu-pqc-roadmap.toml` | `8b7920ca370bdf60d0731ab54202a92bd5976e188fb17665f0a026c1f19b069a` | **changes requested** |
| `examples/policies/nist-ir-8547.toml` | `0e3c804fa42b6a5deabafb4ccd3fb775409723b088703118bfc6bfbcfbe5ed16` | **changes requested** |

**All 15 dates are right and all 15 quotes are verbatim, at the cited place.** The faults are in which findings the rules match.

## Sources opened (2026-12-23)

| Source | Version | SHA-256 of the file | How |
|---|---|---|---|
| NSA, CNSA 2.0 FAQ (media.defense.gov) | October 2026, Ver. 2.2, 31 pages | `bc430341c4ae2ca9af723dc4425a05f2d6dfc8e401bf36c3827e17b01362c60d` | The host refuses direct downloads from here (403). The first checker got the PDF of the official URL through a fetching service; the second could check it by title, document number and quotes only. Somebody who can open the URL should compare the hash |
| EU coordinated roadmap, Part 1 (ec.europa.eu, document 117507) | 1.1, 11.06.2025, 17 pages | `e76b0ea3abe5606e71d49c154a2fe1422413b5c31d0cc8dbf87a74263ead00ea` | Fetched twice from the cited URL, same bytes |
| NIST IR 8547 (nvlpubs.nist.gov) | Final, October 2026, 34 pages | `3049cdfdd7c20417cf588a3d55ace6e8813982d1499502b7ef69e9593b2dc280` | Fetched twice from the cited URL, same bytes |

## Result per entry

"Verified" needs source, date, quote and mapping right for both checkers.

| Entry | Source: section, printed page | Date and quote | Mapping | Result |
|---|---|---|---|---|
| `cnsa2-aes-256-only` | FAQ p. 17; AES row p. 7 | right | right (both) | **verified** |
| `cnsa2-ml-kem-1024-only` | FAQ p. 17; ML-KEM row p. 7 | right | right (both) | **verified** |
| `cnsa2-ml-dsa-87-only` | FAQ p. 17; ML-DSA row p. 7 | right | right (both) | **verified** |
| `cnsa2-quantum-vulnerable-key-establishment` | FAQ p. 17, supported by p. 22 | right | disputed: PP-F1 | not verified |
| `cnsa2-quantum-vulnerable` | FAQ p. 17 | right | wrong (both): PP-F1 | not verified |
| `cnsa2-sha-384-or-512` | FAQ p. 17; SHA row p. 8 | right | wrong (both): PP-F3 | not verified |
| `eu-roadmap-high-risk` | Sec. 4.1, p. 6 | right | wrong (both): PP-F1 | not verified |
| `eu-roadmap-medium-risk` | Sec. 4.1, p. 6 | right | wrong (both): PP-F1 | not verified |
| `eu-roadmap-software-upgrades` | Sec. 4.1, box, p. 7 | right | wrong (both): PP-F2 | not verified |
| `nist-ir8547-signatures-deprecated` | Sec. 4.1.1, Table 2, p. 15 | right | wrong (both): PP-F1 | not verified |
| `nist-ir8547-signatures-disallowed` | Sec. 4.1.1, Table 2, p. 15 | right | wrong (both): PP-F1 | not verified |
| `nist-ir8547-key-establishment-deprecated` | Sec. 4.1.2, Table 4, pp. 16-17 | right | disputed: PP-F1 | not verified |
| `nist-ir8547-key-establishment-disallowed` | Sec. 4.1.2, Table 4, pp. 16-17 | right | disputed: PP-F1 | not verified |
| `nist-ir8547-other-deprecated` | Sec. 4, p. 13 | right | disputed: PP-F1 | not verified |
| `nist-ir8547-other-disallowed` | Sec. 4, p. 13 | right | disputed: PP-F1 | not verified |

**Dissent.** The first checker verified the five disputed entries: Table 4 starts at 112 bits, so FFDH-1024 is not in it, and the sources do not name weaker keys there. The second calls them wrong, because a weaker key passes the pack. The lead leaves them open: the date and the quote stand, and one change (PP-F1) settles all five.

## Findings

| ID | Severity | Finding | Fix | Source |
|---|---|---|---|---|
| PP-F1 | medium | **A weaker key passes.** The rules match only the status `quantum-vulnerable`; a weaker key has `classically-broken` instead. Reproduced by both: an RSA-2048 certificate signed with SHA-1, RSA-1024 in a certificate or in code, and DSA-2048 pass all three packs with exit 0 at 2036-01-01, while RSA-2048 with SHA-256 fails. NIST Table 2 names RSA from 112 bits up, so the SHA-1-signed RSA-2048 key is in the table | Match `classically-broken` with the public-key families as well; a trial rule caught all of them. Keep the status rule for protocol findings | r1-1, adv-1 |
| PP-F2 | medium | `eu-roadmap-software-upgrades` can never match a scan: no detector gives the usage `code-or-document-signing`. `docs/POLICY.md` presents the rule as working. It is also an interpretation of the source that is not labelled so | A detector for that usage, or remove the rule; correct POLICY.md | r1-2, adv-2 |
| PP-F3 | medium | The SHA rule names SHA-512/224 and SHA-512/256, but the scanner reports both as SHA-512 (C1-F9 in [C1-classification.md](C1-classification.md)), so they never match. SHA-1 is missed too | Fix the classifier; add SHA-1 | r1-3, adv-3 |
| PP-F4 | low | The CNSA pack passes SLH-DSA, ChaCha20-Poly1305, FN-DSA, HashML-DSA-87 and the draft algorithms without naming them as left out (FAQ pp. 10-11, 15-16) | Add rules, or list them | r1-4, adv-4 |
| PP-F5 | low | Entries show as "pending" until 2031 where CNSA 1.0 already excludes the algorithm, such as AES-128 and P-256 (FAQ p. 24) | Say so in the pack | r1-5, adv-5 |
| PP-F6 | low | The pack's header and `docs/research/VISION_REVIEW.md` say the FAQ has no version date. Every page reads "October 2026 Ver. 2.2" | Correct both | r1-6, adv-6 |

Right as built: the rules fire on the day after each date, and "deprecated" and "disallowed" are mapped as the sources use them.

## Not checked

The documents the sources refer to (CNSSP 15, EO 14412, OMB M-26-15, NSM-10, SP 800-131A). The severities, which the pack headers call the author's own.
